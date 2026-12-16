import argparse
import ipaddress
from typing import Sequence


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def _port(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer from 1 to 65535") from exc
    if not 1 <= number <= 65535:
        raise argparse.ArgumentTypeError("must be an integer from 1 to 65535")
    return number


def _ip_address(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        return ipaddress.ip_address(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid IP address: {value}") from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sniffer",
        description="Capture and inspect packets on a network interface.",
        epilog="EXPRESSION supports tcpdump-style packet filtering.",
    )
    parser.add_argument(
        "-i",
        "--interface",
        dest="interfaces",
        action="append",
        required=True,
        metavar="IFACE",
        help="network interface to listen on (may be specified more than once)",
    )
    parser.add_argument("-w", "--write", metavar="FILE", help="write captured packets to FILE")
    parser.add_argument(
        "-c",
        "--count",
        type=_positive_int,
        metavar="N",
        help="stop after capturing N packets (default: until interrupted)",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="show parsed header fields")
    parser.add_argument("-x", "--hex", action="store_true", help="show a hex dump of each packet")
    parser.add_argument("--proto", choices=("tcp", "udp"), help="only show this transport protocol")
    parser.add_argument("--host", type=_ip_address, metavar="IP", help="match either packet address")
    parser.add_argument("--port", type=_port, metavar="PORT", help="match either transport port")
    parser.add_argument(
        "expression",
        nargs="*",
        metavar="EXPRESSION",
        help="tcpdump-style filter expression",
    )
    return parser


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    args = build_parser().parse_args(argv)
    args.expression = " ".join(args.expression) or None
    return args


def main(argv: Sequence[str] | None = None) -> int:
    parse_args(argv)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
