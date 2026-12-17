import ipaddress
import re
from collections.abc import Callable

from models import DecodedPacket


_TOKEN_PATTERN = re.compile(r"\(|\)|[^\s()]+")
_IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
_IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
_Predicate = Callable[[DecodedPacket], bool]


class FilterSyntaxError(ValueError):
    pass


class PacketFilter:
    def __init__(
        self,
        protocol: str | None = None,
        host: str | _IPAddress | None = None,
        port: int | None = None,
        expression: str | None = None,
    ) -> None:
        self._protocol = protocol.upper() if protocol else None
        self._host = _parse_address(host) if host is not None else None
        self._port = port
        self._expression = (
            _FilterParser(expression).parse() if expression else None
        )

    def matches(self, packet: DecodedPacket) -> bool:
        if self._protocol is not None and packet.protocol != self._protocol:
            return False
        if self._host is not None:
            if self._host not in _packet_addresses(packet, None):
                return False
        if self._port is not None and self._port not in (
            packet.source_port,
            packet.destination_port,
        ):
            return False
        return self._expression is None or self._expression(packet)


class _FilterParser:
    def __init__(self, expression: str) -> None:
        self._tokens = _TOKEN_PATTERN.findall(expression)
        self._position = 0

    def parse(self) -> _Predicate:
        if not self._tokens:
            raise FilterSyntaxError("filter expression is empty")
        predicate = self._parse_or()
        if self._position != len(self._tokens):
            raise FilterSyntaxError(
                f"unexpected token {self._tokens[self._position]!r}"
            )
        return predicate

    def _parse_or(self) -> _Predicate:
        predicate = self._parse_and()
        while self._accept("or"):
            right = self._parse_and()
            left = predicate
            predicate = lambda packet, left=left, right=right: (
                left(packet) or right(packet)
            )
        return predicate

    def _parse_and(self) -> _Predicate:
        predicate = self._parse_not()
        while self._accept("and"):
            right = self._parse_not()
            left = predicate
            predicate = lambda packet, left=left, right=right: (
                left(packet) and right(packet)
            )
        return predicate

    def _parse_not(self) -> _Predicate:
        if self._accept("not"):
            predicate = self._parse_not()
            return lambda packet: not predicate(packet)
        if self._accept("("):
            predicate = self._parse_or()
            if not self._accept(")"):
                raise FilterSyntaxError("missing closing parenthesis")
            return predicate
        return self._parse_primitive()

    def _parse_primitive(self) -> _Predicate:
        qualifier: str | None = None
        token = self._take().lower()
        if token in ("src", "dst"):
            qualifier = token
            token = self._take().lower()

        if token in ("tcp", "udp"):
            if qualifier is not None:
                raise FilterSyntaxError(f"{qualifier} cannot qualify {token}")
            protocol = token.upper()
            return lambda packet: packet.protocol == protocol
        if token in ("ip", "ip6"):
            if qualifier is not None:
                raise FilterSyntaxError(f"{qualifier} cannot qualify {token}")
            header_name = "IPv4" if token == "ip" else "IPv6"
            return lambda packet: any(
                header.name == header_name for header in packet.headers
            )
        if token == "host":
            address = _parse_address(self._take())
            return lambda packet: address in _packet_addresses(packet, qualifier)
        if token == "net":
            network = _parse_network(self._take())
            return lambda packet: any(
                address.version == network.version and address in network
                for address in _packet_addresses(packet, qualifier)
            )
        if token == "port":
            port = _parse_port(self._take())
            if qualifier == "src":
                return lambda packet: packet.source_port == port
            if qualifier == "dst":
                return lambda packet: packet.destination_port == port
            return lambda packet: port in (
                packet.source_port,
                packet.destination_port,
            )
        raise FilterSyntaxError(f"unknown filter primitive {token!r}")

    def _accept(self, expected: str) -> bool:
        if self._position < len(self._tokens):
            if self._tokens[self._position].lower() == expected:
                self._position += 1
                return True
        return False

    def _take(self) -> str:
        if self._position >= len(self._tokens):
            raise FilterSyntaxError("incomplete filter expression")
        token = self._tokens[self._position]
        self._position += 1
        return token


def _parse_address(value: str | _IPAddress) -> _IPAddress:
    if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return value
    try:
        return ipaddress.ip_address(value)
    except ValueError as exc:
        raise FilterSyntaxError(f"invalid host address {value!r}") from exc


def _parse_network(value: str) -> _IPNetwork:
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise FilterSyntaxError(f"invalid network {value!r}") from exc


def _parse_port(value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        raise FilterSyntaxError(f"invalid port {value!r}") from exc
    if not 0 <= port <= 65535:
        raise FilterSyntaxError(f"port {value!r} is outside 0..65535")
    return port


def _packet_addresses(
    packet: DecodedPacket,
    qualifier: str | None,
) -> tuple[_IPAddress, ...]:
    values = (
        (packet.source,)
        if qualifier == "src"
        else (packet.destination,)
        if qualifier == "dst"
        else (packet.source, packet.destination)
    )
    addresses: list[_IPAddress] = []
    for value in values:
        if value is None:
            continue
        try:
            addresses.append(ipaddress.ip_address(value))
        except ValueError:
            continue
    return tuple(addresses)
