from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Generator, Mapping, Protocol


class DecodeLevel(Enum):
    UNKNOWN = "unknown"
    LINK = "link"
    NETWORK = "network"
    TRANSPORT = "transport"


@dataclass(frozen=True)
class CapturedPacket:
    data: bytes
    caplen: int
    len: int
    timestamp: datetime
    interface_name: str
    dlt: int


@dataclass(frozen=True)
class DecodedHeader:
    name: str
    fields: Mapping[str, str | int | bool]


@dataclass(frozen=True)
class DecodedPacket:
    headers: tuple[DecodedHeader, ...]
    protocol: str
    source: str | None
    destination: str | None
    source_port: int | None
    destination_port: int | None
    tcp_flags: int | None
    frame_length: int
    decoded_through: DecodeLevel


class PacketCapture(Protocol):
    def capture(self) -> Generator[CapturedPacket, None, None]:
        ...


class PacketDecoder(Protocol):
    def decode(self, packet: CapturedPacket) -> DecodedPacket:
        ...
