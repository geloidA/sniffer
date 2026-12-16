import struct
import sys
import unittest
from datetime import datetime, timezone

from decoder import (
    UnsupportedDatalinkError,
    decode_packet,
    normalize_ethernet_frame,
)
from models import CapturedPacket, DecodeLevel


def _captured(data: bytes, dlt: int = 1, caplen: int | None = None) -> CapturedPacket:
    return CapturedPacket(
        data=data,
        caplen=len(data) if caplen is None else caplen,
        len=len(data) + 4,
        timestamp=datetime.now(timezone.utc),
        interface_name="test0",
        dlt=dlt,
    )


def _ethernet(payload: bytes, ethertype: int = 0x0800) -> bytes:
    return (
        bytes.fromhex("00112233445566778899aabb")
        + ethertype.to_bytes(2, "big")
        + payload
    )


def _ipv4(
    payload: bytes,
    protocol: int,
    options: bytes = b"",
    fragment_field: int = 0,
) -> bytes:
    header_length = 20 + len(options)
    total_length = header_length + len(payload)
    header = (
        bytes((0x40 | (header_length // 4), 0))
        + total_length.to_bytes(2, "big")
        + b"\x12\x34"
        + fragment_field.to_bytes(2, "big")
        + bytes((64, protocol))
        + b"\x00\x00"
        + bytes((192, 0, 2, 1, 198, 51, 100, 2))
        + options
    )
    return header + payload


def _tcp(data_offset: int = 5, flags: int = 0x12, options: bytes = b"") -> bytes:
    return (
        (12345).to_bytes(2, "big")
        + (443).to_bytes(2, "big")
        + (1).to_bytes(4, "big")
        + (2).to_bytes(4, "big")
        + bytes((data_offset << 4, flags))
        + (64240).to_bytes(2, "big")
        + b"\x00\x00\x00\x00"
        + options
    )


class DecodePacketTests(unittest.TestCase):
    def test_normalizes_ethernet_and_null_packets(self) -> None:
        ethernet_frame = _ethernet(b"ethernet payload")
        self.assertEqual(
            normalize_ethernet_frame(_captured(ethernet_frame)),
            ethernet_frame,
        )

        payload = b"network payload"
        for family, ethertype in ((2, 0x0800), (23, 0x86DD)):
            with self.subTest(family=family):
                loopback_packet = family.to_bytes(4, sys.byteorder) + payload
                normalized = normalize_ethernet_frame(
                    _captured(loopback_packet, dlt=0)
                )
                self.assertEqual(normalized[:12], b"\x00" * 12)
                self.assertEqual(int.from_bytes(normalized[12:14], "big"), ethertype)
                self.assertEqual(normalized[14:], payload)

    def test_normalization_rejects_unknown_dlt_and_null_family(self) -> None:
        with self.assertRaisesRegex(UnsupportedDatalinkError, "datalink type 999"):
            normalize_ethernet_frame(_captured(b"not ethernet", dlt=999))

        loopback_packet = (999).to_bytes(4, sys.byteorder) + b"payload"
        with self.assertRaisesRegex(UnsupportedDatalinkError, "address family 999"):
            normalize_ethernet_frame(_captured(loopback_packet, dlt=0))

    def test_normalization_rejects_truncated_null_header(self) -> None:
        with self.assertRaisesRegex(ValueError, "truncated DLT_NULL"):
            normalize_ethernet_frame(_captured(b"\x02\x00\x00", dlt=0))

    def test_decodes_variable_ipv4_and_tcp_headers(self) -> None:
        frame = _ethernet(
            _ipv4(_tcp(data_offset=6, options=b"\x01" * 4), 6, options=b"\x02" * 4)
        )

        decoded = decode_packet(_captured(frame))

        self.assertEqual(decoded.protocol, "TCP")
        self.assertEqual(decoded.source_port, 12345)
        self.assertEqual(decoded.destination_port, 443)
        self.assertEqual(decoded.tcp_flags, 0x12)
        self.assertEqual(decoded.decoded_through, DecodeLevel.TRANSPORT)
        self.assertEqual(
            set(decoded.headers[0].fields),
            {"src", "dst", "type"},
        )
        self.assertEqual(
            set(decoded.headers[1].fields),
            {"src", "dst", "ttl", "proto", "len", "id", "flags", "fragment_offset", "checksum"},
        )
        self.assertEqual(
            set(decoded.headers[2].fields),
            {"sport", "dport", "seq", "ack", "flags", "window", "checksum"},
        )

    def test_does_not_decode_transport_in_non_initial_ipv4_fragment(self) -> None:
        frame = _ethernet(_ipv4(_tcp(), 6, fragment_field=1))

        decoded = decode_packet(_captured(frame))

        self.assertEqual(decoded.protocol, "IPv4(proto=6)")
        self.assertEqual(decoded.decoded_through, DecodeLevel.NETWORK)
        self.assertIsNone(decoded.source_port)
        self.assertEqual(len(decoded.headers), 2)

    def test_invalid_tcp_data_offset_stops_at_network_layer(self) -> None:
        frame = _ethernet(_ipv4(_tcp(data_offset=4), 6))

        decoded = decode_packet(_captured(frame))

        self.assertEqual(decoded.protocol, "IPv4(proto=6)")
        self.assertEqual(decoded.decoded_through, DecodeLevel.NETWORK)
        self.assertIsNone(decoded.tcp_flags)

    def test_unknown_ip_protocol_stops_at_network_layer(self) -> None:
        frame = _ethernet(_ipv4(b"\x00" * 8, 99))

        decoded = decode_packet(_captured(frame))

        self.assertEqual(decoded.protocol, "IPv4(proto=99)")
        self.assertEqual(decoded.decoded_through, DecodeLevel.NETWORK)
        self.assertIsNone(decoded.source_port)

    def test_invalid_udp_length_stops_at_network_layer(self) -> None:
        udp = (1000).to_bytes(2, "big") + (2000).to_bytes(2, "big") + b"\x00\x07\x00\x00"
        frame = _ethernet(_ipv4(udp, 17))

        decoded = decode_packet(_captured(frame))

        self.assertEqual(decoded.protocol, "IPv4(proto=17)")
        self.assertEqual(decoded.decoded_through, DecodeLevel.NETWORK)
        self.assertIsNone(decoded.source_port)

    def test_decodes_ipv6_udp_from_non_ethernet_dlt(self) -> None:
        source = bytes.fromhex("20010db8000000000000000000000001")
        destination = bytes.fromhex("20010db8000000000000000000000002")
        udp = (53).to_bytes(2, "big") + (53000).to_bytes(2, "big") + b"\x00\x08\x00\x00"
        ipv6 = (
            (6 << 28 | 0x12345).to_bytes(4, "big")
            + len(udp).to_bytes(2, "big")
            + bytes((17, 64))
            + source
            + destination
            + udp
        )

        decoded = decode_packet(_captured(ipv6, dlt=229))

        self.assertEqual(decoded.protocol, "UDP")
        self.assertEqual(decoded.source, "2001:db8::1")
        self.assertEqual(decoded.destination, "2001:db8::2")
        self.assertEqual(decoded.source_port, 53)
        self.assertEqual(decoded.decoded_through, DecodeLevel.TRANSPORT)
        self.assertEqual(
            set(decoded.headers[0].fields),
            {"src", "dst", "payload_length", "next_header", "hop_limit", "flow_label"},
        )
        self.assertEqual(
            set(decoded.headers[1].fields),
            {"sport", "dport", "len", "checksum"},
        )

    def test_decodes_ipv4_from_null_loopback_dlt(self) -> None:
        udp = (1234).to_bytes(2, "big") + (53).to_bytes(2, "big") + b"\x00\x08\x00\x00"
        loopback_packet = (2).to_bytes(4, sys.byteorder) + _ipv4(udp, 17)

        decoded = decode_packet(_captured(loopback_packet, dlt=0))

        self.assertEqual(decoded.protocol, "UDP")
        self.assertEqual(decoded.source, "192.0.2.1")
        self.assertEqual(decoded.source_port, 1234)
        self.assertEqual(decoded.headers[0].name, "IPv4")

    def test_decodes_linux_cooked_linktypes(self) -> None:
        udp = (1234).to_bytes(2, "big") + (53).to_bytes(2, "big") + b"\x00\x08\x00\x00"
        ipv4 = _ipv4(udp, 17)
        address = bytes.fromhex("0011223344550000")
        packets = (
            (113, struct.pack("!HHH8sH", 0, 1, 6, address, 0x0800) + ipv4),
            (276, struct.pack("!HHIHBB8s", 0x0800, 0, 7, 1, 0, 6, address) + ipv4),
        )

        for dlt, data in packets:
            with self.subTest(dlt=dlt):
                decoded = decode_packet(_captured(data, dlt=dlt))
                self.assertEqual(decoded.protocol, "UDP")
                self.assertEqual(decoded.source_port, 1234)
                self.assertEqual(decoded.headers[0].name, "IPv4")

    def test_unknown_ethertype_and_unknown_dlt_are_not_assumed_to_be_ip(self) -> None:
        frame = _ethernet(b"payload", ethertype=0x0806)

        decoded_ethernet = decode_packet(_captured(frame))
        decoded_unknown_dlt = decode_packet(_captured(frame, dlt=999))

        self.assertEqual(decoded_ethernet.protocol, "ETH(type=0x0806)")
        self.assertEqual(decoded_ethernet.decoded_through, DecodeLevel.LINK)
        self.assertEqual(decoded_unknown_dlt.protocol, "DLT(999)")
        self.assertEqual(decoded_unknown_dlt.decoded_through, DecodeLevel.UNKNOWN)
        self.assertEqual(decoded_unknown_dlt.headers, ())

    def test_truncated_capture_does_not_read_past_caplen(self) -> None:
        frame = _ethernet(_ipv4(_tcp(), 6))

        decoded = decode_packet(_captured(frame, caplen=20))

        self.assertEqual(decoded.protocol, "ETH(type=0x0800)")
        self.assertEqual(decoded.decoded_through, DecodeLevel.LINK)
        self.assertEqual(len(decoded.headers), 1)


if __name__ == "__main__":
    unittest.main()
