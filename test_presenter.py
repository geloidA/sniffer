import io
import unittest
from datetime import datetime, timezone

from models import CapturedPacket, DecodedHeader, DecodedPacket, DecodeLevel
from presenter import present_packet


class FlushCountingStream(io.StringIO):
    def __init__(self) -> None:
        super().__init__()
        self.flush_count = 0

    def flush(self) -> None:
        self.flush_count += 1
        super().flush()


def _captured(data: bytes = b"") -> CapturedPacket:
    return CapturedPacket(
        data=data,
        caplen=len(data),
        len=len(data),
        timestamp=datetime(2026, 12, 16, 7, 8, 9, 123456, tzinfo=timezone.utc),
        interface_name="eth0",
        dlt=1,
    )


class PresenterTests(unittest.TestCase):
    def test_formats_tcp_summary_using_capture_timestamp_and_flushes(self) -> None:
        captured = _captured()
        decoded = DecodedPacket(
            headers=(),
            protocol="TCP",
            source="192.0.2.1",
            destination="198.51.100.2",
            source_port=12345,
            destination_port=443,
            tcp_flags=0x12,
            frame_length=74,
            decoded_through=DecodeLevel.TRANSPORT,
        )
        output = FlushCountingStream()

        present_packet(captured, decoded, output=output)

        self.assertEqual(
            output.getvalue(),
            "07:08:09.123456 eth0 TCP 192.0.2.1:12345 > "
            "198.51.100.2:443 74 [S.]\n",
        )
        self.assertEqual(output.flush_count, 1)

    def test_formats_ipv6_udp_and_verbose_headers(self) -> None:
        captured = _captured()
        decoded = DecodedPacket(
            headers=(
                DecodedHeader(
                    "Ethernet",
                    {"src": "00:11:22:33:44:55", "dst": "66:77:88:99:aa:bb", "type": 0x86DD},
                ),
                DecodedHeader(
                    "IPv6",
                    {
                        "src": "2001:db8::1",
                        "dst": "2001:db8::2",
                        "hop_limit": 64,
                        "next_header": 17,
                        "payload_length": 8,
                        "flow_label": 0x12345,
                    },
                ),
                DecodedHeader(
                    "UDP",
                    {"sport": 53, "dport": 53000, "len": 8, "checksum": 0xABCD},
                ),
            ),
            protocol="UDP",
            source="2001:db8::1",
            destination="2001:db8::2",
            source_port=53,
            destination_port=53000,
            tcp_flags=None,
            frame_length=62,
            decoded_through=DecodeLevel.TRANSPORT,
        )
        output = FlushCountingStream()

        present_packet(captured, decoded, verbose=True, output=output)

        self.assertEqual(
            output.getvalue().splitlines(),
            [
                "07:08:09.123456 eth0 UDP [2001:db8::1]:53 > "
                "[2001:db8::2]:53000 62",
                "    Ethernet: src=00:11:22:33:44:55 dst=66:77:88:99:aa:bb "
                "type=0x86dd",
                "    IPv6: src=2001:db8::1 dst=2001:db8::2 hop_limit=64 "
                "next_header=17 payload_length=8 flow_label=74565",
                "    UDP: sport=53 dport=53000 len=8 checksum=0xabcd",
            ],
        )
        self.assertEqual(output.flush_count, 4)

    def test_formats_ipv4_tcp_fields_and_hex_dump(self) -> None:
        captured = _captured(bytes(range(18)))
        decoded = DecodedPacket(
            headers=(
                DecodedHeader(
                    "IPv4",
                    {
                        "src": "192.0.2.1",
                        "dst": "198.51.100.2",
                        "ttl": 64,
                        "proto": 6,
                        "len": 40,
                        "id": 0x1234,
                        "flags": 2,
                        "fragment_offset": 0,
                        "checksum": 0xABCD,
                    },
                ),
                DecodedHeader(
                    "TCP",
                    {
                        "sport": 1234,
                        "dport": 80,
                        "seq": 1,
                        "ack": 2,
                        "flags": 0x18,
                        "window": 4096,
                        "checksum": 0x1234,
                    },
                ),
            ),
            protocol="TCP",
            source="192.0.2.1",
            destination="198.51.100.2",
            source_port=1234,
            destination_port=80,
            tcp_flags=0x18,
            frame_length=58,
            decoded_through=DecodeLevel.TRANSPORT,
        )
        output = FlushCountingStream()

        present_packet(
            captured,
            decoded,
            verbose=True,
            hex_dump=True,
            output=output,
        )

        lines = output.getvalue().splitlines()
        self.assertEqual(lines[0], "07:08:09.123456 eth0 TCP 192.0.2.1:1234 > 198.51.100.2:80 58 [P.]")
        self.assertIn("id=0x1234 flags=DF fragment_offset=0 checksum=0xabcd", lines[1])
        self.assertIn("flags=[P.] window=4096 checksum=0x1234", lines[2])
        self.assertEqual(lines[3], "0000  00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f  ................")
        self.assertEqual(lines[4], "0010  10 11                                            ..")
        self.assertEqual(output.flush_count, 5)


if __name__ == "__main__":
    unittest.main()
