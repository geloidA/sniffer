import ipaddress
import struct
from dataclasses import dataclass, field

from models import CapturedPacket, DecodeLevel, DecodedHeader, DecodedPacket


_DLT_NULL = 0
_DLT_EN10MB = 1
_DLT_RAW = 12
_DLT_LOOP = 108
_DLT_LINUX_SLL = 113
_DLT_IPV4 = 228
_DLT_IPV6 = 229
_DLT_LINUX_SLL2 = 276

_ETHERTYPE_IPV4 = 0x0800
_ETHERTYPE_IPV6 = 0x86DD
_IPV6_FAMILIES = {10, 23, 24, 28, 30}

_ETHERNET_HEADER = struct.Struct("!6s6sH")
_IPV4_HEADER = struct.Struct("!BBHHHBBH4s4s")
_IPV6_HEADER = struct.Struct("!IHBB16s16s")
_TCP_HEADER = struct.Struct("!HHIIHHHH")
_UDP_HEADER = struct.Struct("!HHHH")
_LINUX_SLL_HEADER = struct.Struct("!HHH8sH")
_LINUX_SLL2_HEADER = struct.Struct("!HHIHBB8s")
_NULL_HEADER = struct.Struct("=I")
_LOOP_HEADER = struct.Struct("!I")


class UnsupportedDatalinkError(ValueError):
    """Raised when a captured packet cannot be normalized to Ethernet."""


@dataclass
class _DecodeContext:
    data: bytes
    frame_length: int
    protocol: str
    headers: list[DecodedHeader] = field(default_factory=list)
    source: str | None = None
    destination: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    tcp_flags: int | None = None
    decoded_through: DecodeLevel = DecodeLevel.UNKNOWN

    def result(self) -> DecodedPacket:
        return DecodedPacket(
            headers=tuple(self.headers),
            protocol=self.protocol,
            source=self.source,
            destination=self.destination,
            source_port=self.source_port,
            destination_port=self.destination_port,
            tcp_flags=self.tcp_flags,
            frame_length=self.frame_length,
            decoded_through=self.decoded_through,
        )


def normalize_ethernet_frame(packet: CapturedPacket) -> bytes:
    data = packet.data[: max(0, min(packet.caplen, len(packet.data)))]
    if packet.dlt == _DLT_EN10MB:
        return data
    if packet.dlt != _DLT_NULL:
        raise UnsupportedDatalinkError(
            f"unsupported datalink type {packet.dlt}; expected DLT_EN10MB or DLT_NULL"
        )
    if len(data) < _NULL_HEADER.size:
        raise ValueError("truncated DLT_NULL address-family header")

    (family,) = _NULL_HEADER.unpack_from(data)
    if family == 2:
        ethertype = _ETHERTYPE_IPV4
    elif family in _IPV6_FAMILIES:
        ethertype = _ETHERTYPE_IPV6
    else:
        raise UnsupportedDatalinkError(
            f"unsupported DLT_NULL address family {family}"
        )

    ethernet_header = _ETHERNET_HEADER.pack(b"\x00" * 6, b"\x00" * 6, ethertype)
    return ethernet_header + data[_NULL_HEADER.size :]


def normalize_captured_packet(packet: CapturedPacket) -> CapturedPacket:
    if packet.caplen > packet.len:
        raise ValueError("captured length exceeds original packet length")

    frame = normalize_ethernet_frame(packet)
    original_length = packet.len
    if packet.dlt == _DLT_NULL:
        if original_length < _NULL_HEADER.size:
            raise ValueError("original DLT_NULL packet is shorter than its header")
        original_length += _ETHERNET_HEADER.size - _NULL_HEADER.size

    return CapturedPacket(
        data=frame,
        caplen=len(frame),
        len=original_length,
        timestamp=packet.timestamp,
        interface_name=packet.interface_name,
        dlt=_DLT_EN10MB,
    )


def decode_packet(packet: CapturedPacket) -> DecodedPacket:
    data = packet.data[: max(0, min(packet.caplen, len(packet.data)))]
    context = _DecodeContext(
        data=data,
        frame_length=packet.len,
        protocol=f"DLT({packet.dlt})",
    )

    if packet.dlt == _DLT_EN10MB:
        _decode_ethernet(context)
    elif packet.dlt == _DLT_RAW:
        version = data[0] >> 4 if data else None
        _decode_network(
            context,
            offset=0,
            version=version,
            fallback_protocol=context.protocol,
            fallback_level=DecodeLevel.UNKNOWN,
        )
    elif packet.dlt == _DLT_IPV4:
        _decode_network(
            context,
            offset=0,
            version=4,
            fallback_protocol=context.protocol,
            fallback_level=DecodeLevel.UNKNOWN,
        )
    elif packet.dlt == _DLT_IPV6:
        _decode_network(
            context,
            offset=0,
            version=6,
            fallback_protocol=context.protocol,
            fallback_level=DecodeLevel.UNKNOWN,
        )
    elif packet.dlt in (_DLT_NULL, _DLT_LOOP):
        _decode_loopback(context, packet.dlt)
    elif packet.dlt == _DLT_LINUX_SLL:
        _decode_linux_sll(context)
    elif packet.dlt == _DLT_LINUX_SLL2:
        _decode_linux_sll2(context)

    return context.result()


def _decode_ethernet(context: _DecodeContext) -> None:
    if len(context.data) < _ETHERNET_HEADER.size:
        context.protocol = "ETH"
        return

    destination_bytes, source_bytes, ethertype = _ETHERNET_HEADER.unpack_from(context.data)
    context.source = _format_address(source_bytes)
    context.destination = _format_address(destination_bytes)
    context.headers.append(
        DecodedHeader(
            "Ethernet",
            {
                "src": context.source,
                "dst": context.destination,
                "type": ethertype,
            },
        )
    )
    _decode_network(
        context,
        offset=_ETHERNET_HEADER.size,
        ethertype=ethertype,
        fallback_protocol=f"ETH(type=0x{ethertype:04x})",
        fallback_level=DecodeLevel.LINK,
    )


def _decode_loopback(context: _DecodeContext, dlt: int) -> None:
    header = _NULL_HEADER if dlt == _DLT_NULL else _LOOP_HEADER
    if len(context.data) < header.size:
        context.protocol = "NULL" if dlt == _DLT_NULL else "LOOP"
        context.protocol = "NULL" if dlt == _DLT_NULL else "LOOP"
        return

    (family,) = header.unpack_from(context.data)
    fallback = f"{'NULL' if dlt == _DLT_NULL else 'LOOP'}(family={family})"
    _decode_network(
        context,
        offset=header.size,
        family=family,
        fallback_protocol=fallback,
        fallback_level=DecodeLevel.LINK,
    )


def _decode_linux_sll(context: _DecodeContext) -> None:
    if len(context.data) < _LINUX_SLL_HEADER.size:
        context.protocol = "SLL"
        return

    _, _, address_length, address, ethertype = _LINUX_SLL_HEADER.unpack_from(context.data)
    context.source = _source_address(address, address_length)
    _decode_network(
        context,
        offset=_LINUX_SLL_HEADER.size,
        ethertype=ethertype,
        fallback_protocol=f"SLL(proto=0x{ethertype:04x})",
        fallback_level=DecodeLevel.LINK,
    )


def _decode_linux_sll2(context: _DecodeContext) -> None:
    if len(context.data) < _LINUX_SLL2_HEADER.size:
        context.protocol = "SLL2"
        return

    ethertype, _, _, _, _, address_length, address = _LINUX_SLL2_HEADER.unpack_from(
        context.data
    )
    context.source = _source_address(address, address_length)
    _decode_network(
        context,
        offset=_LINUX_SLL2_HEADER.size,
        ethertype=ethertype,
        fallback_protocol=f"SLL2(proto=0x{ethertype:04x})",
        fallback_level=DecodeLevel.LINK,
    )


def _decode_network(
    context: _DecodeContext,
    offset: int,
    fallback_protocol: str,
    fallback_level: DecodeLevel,
    ethertype: int | None = None,
    version: int | None = None,
    family: int | None = None,
) -> None:
    context.protocol = fallback_protocol
    context.decoded_through = fallback_level

    if ethertype is not None:
        version = {
            _ETHERTYPE_IPV4: 4,
            _ETHERTYPE_IPV6: 6,
        }.get(ethertype)
    elif family is not None:
        if family == 2:
            version = 4
        elif family in _IPV6_FAMILIES:
            version = 6
        else:
            version = None

    if version == 4:
        _decode_ipv4(context, offset)
    elif version == 6:
        _decode_ipv6(context, offset)


def _decode_ipv4(context: _DecodeContext, offset: int) -> None:
    if len(context.data) - offset < _IPV4_HEADER.size:
        return

    (
        version_ihl,
        _,
        total_length,
        identification,
        fragment_field,
        ttl,
        protocol_number,
        checksum,
        source_bytes,
        destination_bytes,
    ) = _IPV4_HEADER.unpack_from(context.data, offset)
    version = version_ihl >> 4
    header_length = (version_ihl & 0x0F) * 4
    if version != 4 or header_length < _IPV4_HEADER.size:
        return
    if len(context.data) - offset < header_length:
        return
    if total_length < header_length:
        return

    fragment_offset = fragment_field & 0x1FFF
    context.source = str(ipaddress.IPv4Address(source_bytes))
    context.destination = str(ipaddress.IPv4Address(destination_bytes))
    context.protocol = f"IPv4(proto={protocol_number})"
    context.decoded_through = DecodeLevel.NETWORK
    context.headers.append(
        DecodedHeader(
            "IPv4",
            {
                "src": context.source,
                "dst": context.destination,
                "ttl": ttl,
                "proto": protocol_number,
                "len": total_length,
                "id": identification,
                "flags": (fragment_field >> 13) & 0x07,
                "fragment_offset": fragment_offset,
                "checksum": checksum,
            },
        )
    )

    if fragment_offset != 0:
        return

    payload_offset = offset + header_length
    network_end = min(offset + total_length, len(context.data))
    _decode_transport(
        context,
        payload_offset,
        network_end,
        total_length - header_length,
        protocol_number,
    )


def _decode_ipv6(context: _DecodeContext, offset: int) -> None:
    if len(context.data) - offset < _IPV6_HEADER.size:
        return

    first_word, payload_length, next_header, hop_limit, source_bytes, destination_bytes = (
        _IPV6_HEADER.unpack_from(context.data, offset)
    )
    version = first_word >> 28
    if version != 6:
        return

    context.source = str(ipaddress.IPv6Address(source_bytes))
    context.destination = str(ipaddress.IPv6Address(destination_bytes))
    context.protocol = f"IPv6(nh={next_header})"
    context.decoded_through = DecodeLevel.NETWORK
    context.headers.append(
        DecodedHeader(
            "IPv6",
            {
                "src": context.source,
                "dst": context.destination,
                "hop_limit": hop_limit,
                "next_header": next_header,
                "payload_length": payload_length,
                "flow_label": first_word & 0x000FFFFF,
            },
        )
    )

    payload_offset = offset + _IPV6_HEADER.size
    network_end = min(payload_offset + payload_length, len(context.data))
    _decode_transport(
        context,
        payload_offset,
        network_end,
        payload_length,
        next_header,
    )


def _decode_transport(
    context: _DecodeContext,
    offset: int,
    network_end: int,
    declared_payload_length: int,
    protocol_number: int,
) -> None:
    if protocol_number == 6:
        _decode_tcp(context, offset, network_end, declared_payload_length)
    elif protocol_number == 17:
        _decode_udp(context, offset, network_end, declared_payload_length)


def _decode_tcp(
    context: _DecodeContext,
    offset: int,
    network_end: int,
    declared_payload_length: int,
) -> None:
    if declared_payload_length < _TCP_HEADER.size:
        return
    if network_end - offset < _TCP_HEADER.size:
        return

    (
        source_port,
        destination_port,
        sequence,
        acknowledgement,
        offset_flags,
        window,
        checksum,
        _,
    ) = _TCP_HEADER.unpack_from(context.data, offset)
    data_offset = offset_flags >> 12
    tcp_header_length = data_offset * 4
    if data_offset < 5:
        return
    if tcp_header_length > declared_payload_length:
        return
    if network_end - offset < tcp_header_length:
        return

    context.source_port = source_port
    context.destination_port = destination_port
    flags = offset_flags & 0x01FF
    context.tcp_flags = flags
    context.protocol = "TCP"
    context.decoded_through = DecodeLevel.TRANSPORT
    context.headers.append(
        DecodedHeader(
            "TCP",
            {
                "sport": source_port,
                "dport": destination_port,
                "seq": sequence,
                "ack": acknowledgement,
                "flags": flags,
                "window": window,
                "checksum": checksum,
            },
        )
    )


def _decode_udp(
    context: _DecodeContext,
    offset: int,
    network_end: int,
    declared_payload_length: int,
) -> None:
    if declared_payload_length < _UDP_HEADER.size:
        return
    if network_end - offset < _UDP_HEADER.size:
        return

    source_port, destination_port, udp_length, checksum = _UDP_HEADER.unpack_from(
        context.data, offset
    )
    if udp_length < _UDP_HEADER.size:
        return
    if udp_length > declared_payload_length:
        return

    context.source_port = source_port
    context.destination_port = destination_port
    context.protocol = "UDP"
    context.decoded_through = DecodeLevel.TRANSPORT
    context.headers.append(
        DecodedHeader(
            "UDP",
            {
                "sport": source_port,
                "dport": destination_port,
                "len": udp_length,
                "checksum": checksum,
            },
        )
    )


def _source_address(address: bytes, address_length: int) -> str | None:
    return _format_address(address[:address_length]) if address_length == 6 else None


def _format_address(address: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in address)
