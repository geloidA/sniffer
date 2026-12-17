import unittest

from filtering import FilterSyntaxError, PacketFilter
from models import DecodedHeader, DecodedPacket, DecodeLevel


def _decoded(
    protocol: str = "TCP",
    source: str = "192.0.2.10",
    destination: str = "198.51.100.20",
    source_port: int | None = 12345,
    destination_port: int | None = 443,
    network_header: str = "IPv4",
) -> DecodedPacket:
    return DecodedPacket(
        headers=(DecodedHeader(network_header, {}),),
        protocol=protocol,
        source=source,
        destination=destination,
        source_port=source_port,
        destination_port=destination_port,
        tcp_flags=None,
        frame_length=60,
        decoded_through=DecodeLevel.NETWORK,
    )


class PacketFilterTests(unittest.TestCase):
    def test_combines_simple_filters_and_expression(self) -> None:
        packet_filter = PacketFilter(
            protocol="tcp",
            host="192.0.2.10",
            port=443,
            expression="tcp and (dst port 443 or src net 203.0.113.0/24)",
        )

        self.assertTrue(packet_filter.matches(_decoded()))
        self.assertFalse(packet_filter.matches(_decoded(protocol="UDP")))

    def test_applies_boolean_precedence_and_address_families(self) -> None:
        packet_filter = PacketFilter(
            expression="ip6 or tcp and dst host 198.51.100.20"
        )

        self.assertTrue(packet_filter.matches(_decoded()))
        self.assertTrue(
            PacketFilter(expression="not udp and tcp").matches(_decoded())
        )
        self.assertFalse(
            packet_filter.matches(
                _decoded(
                    protocol="UDP",
                    destination="203.0.113.1",
                    network_header="IPv4",
                )
            )
        )
        self.assertTrue(
            PacketFilter(expression="src net 2001:db8::/32").matches(
                _decoded(
                    source="2001:db8::1",
                    destination="2001:db8::2",
                    network_header="IPv6",
                )
            )
        )

    def test_rejects_malformed_filter_expressions(self) -> None:
        for expression in ("tcp and", "(udp", "src host nope", "port 70000"):
            with self.subTest(expression=expression):
                with self.assertRaises(FilterSyntaxError):
                    PacketFilter(expression=expression)


if __name__ == "__main__":
    unittest.main()
