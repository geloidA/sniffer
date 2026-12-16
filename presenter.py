import sys
from typing import TextIO

from models import CapturedPacket, DecodedHeader, DecodedPacket


_HEADER_FIELD_ORDER = {
    "Ethernet": ("src", "dst", "type"),
    "IPv4": (
        "src",
        "dst",
        "ttl",
        "proto",
        "len",
        "id",
        "flags",
        "fragment_offset",
        "checksum",
    ),
    "IPv6": (
        "src",
        "dst",
        "hop_limit",
        "next_header",
        "payload_length",
        "flow_label",
    ),
    "TCP": ("sport", "dport", "seq", "ack", "flags", "window", "checksum"),
    "UDP": ("sport", "dport", "len", "checksum"),
}
_TCP_FLAG_ORDER = (
    (0x01, "F"),
    (0x02, "S"),
    (0x04, "R"),
    (0x08, "P"),
    (0x10, "."),
    (0x20, "U"),
    (0x40, "E"),
    (0x80, "W"),
    (0x100, "N"),
)
_IPV4_FLAG_ORDER = ((0x04, "R"), (0x02, "DF"), (0x01, "MF"))


def present_packet(
    captured: CapturedPacket,
    decoded: DecodedPacket,
    *,
    verbose: bool = False,
    hex_dump: bool = False,
    output: TextIO | None = None,
) -> None:
    stream = sys.stdout if output is None else output
    timestamp = captured.timestamp.strftime("%H:%M:%S.%f")
    source = _endpoint(decoded.source, decoded.source_port)
    destination = _endpoint(decoded.destination, decoded.destination_port)
    summary = (
        f"{timestamp} {captured.interface_name} {decoded.protocol} "
        f"{source} > {destination} {decoded.frame_length}"
    )
    info = _tcp_info(decoded)
    if info:
        summary = f"{summary} {info}"
    _write_line(stream, summary)

    if verbose:
        for header in decoded.headers:
            _write_line(stream, _format_header(header))

    if hex_dump:
        data = captured.data[: max(0, min(captured.caplen, len(captured.data)))]
        for offset in range(0, len(data), 16):
            _write_line(stream, _format_hex_line(data, offset))


def _endpoint(address: str | None, port: int | None) -> str:
    if address is None:
        return "-"
    if port is None:
        return address
    if ":" in address:
        return f"[{address}]:{port}"
    return f"{address}:{port}"


def _tcp_info(decoded: DecodedPacket) -> str:
    if decoded.protocol != "TCP" or decoded.tcp_flags is None:
        return ""
    flags = "".join(
        label for bit, label in _TCP_FLAG_ORDER if decoded.tcp_flags & bit
    )
    return f"[{flags}]"


def _format_header(header: DecodedHeader) -> str:
    order = _HEADER_FIELD_ORDER.get(header.name, ())
    fields = [
        f"{name}={_format_field(header.name, name, header.fields[name])}"
        for name in order
        if name in header.fields
    ]
    fields.extend(
        f"{name}={_format_field(header.name, name, value)}"
        for name, value in header.fields.items()
        if name not in order
    )
    return f"    {header.name}: {' '.join(fields)}"


def _format_field(header: str, name: str, value: str | int | bool) -> str:
    if isinstance(value, bool):
        return str(value).lower()
    if not isinstance(value, int):
        return value
    if header == "IPv4" and name == "flags":
        flags = ",".join(label for bit, label in _IPV4_FLAG_ORDER if value & bit)
        return flags or "0"
    if header == "TCP" and name == "flags":
        flags = "".join(label for bit, label in _TCP_FLAG_ORDER if value & bit)
        return f"[{flags}]"
    if name in {"type", "id", "checksum"}:
        return f"0x{value:04x}"
    return str(value)


def _format_hex_line(data: bytes, offset: int) -> str:
    chunk = data[offset : offset + 16]
    hexadecimal = " ".join(f"{byte:02x}" for byte in chunk)
    ascii_text = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in chunk)
    return f"{offset:04x}  {hexadecimal:<47}  {ascii_text}"


def _write_line(stream: TextIO, line: str) -> None:
    stream.write(f"{line}\n")
    stream.flush()
