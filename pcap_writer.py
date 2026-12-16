import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO


_GLOBAL_HEADER = struct.Struct("<IHHIIII")
_PACKET_HEADER = struct.Struct("<IIII")
_PCAP_MAGIC = 0xA1B2C3D4
_LINKTYPE_ETHERNET = 1
_UINT32_MAX = 0xFFFFFFFF
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


class PcapWriter:
    def __init__(self, path: str | Path, snaplen: int = 65535) -> None:
        if not 1 <= snaplen <= _UINT32_MAX:
            raise ValueError("snaplen must be between 1 and 4294967295")

        self._file: BinaryIO = Path(path).open("wb")
        self._snaplen = snaplen
        self._closed = False
        try:
            self._write(
                _GLOBAL_HEADER.pack(
                    _PCAP_MAGIC,
                    2,
                    4,
                    0,
                    0,
                    snaplen,
                    _LINKTYPE_ETHERNET,
                )
            )
        except Exception:
            self._file.close()
            self._closed = True
            raise

    def write_packet(
        self,
        frame: bytes,
        timestamp: datetime,
        orig_len: int | None = None,
    ) -> None:
        """Write an Ethernet frame; orig_len, when set, is its normalized wire length."""
        if self._closed:
            raise ValueError("cannot write to a closed PCAP file")
        if not isinstance(frame, bytes):
            raise TypeError("frame must be bytes in normalized Ethernet format")

        incl_len = len(frame)
        if incl_len > self._snaplen:
            raise ValueError("frame length exceeds the PCAP snaplen")
        if orig_len is None:
            orig_len = incl_len
        if not incl_len <= orig_len <= _UINT32_MAX:
            raise ValueError("orig_len must be at least incl_len and fit in uint32")

        seconds, microseconds = self._timestamp_parts(timestamp)
        self._write(_PACKET_HEADER.pack(seconds, microseconds, incl_len, orig_len))
        self._write(frame)

    def close(self) -> None:
        if not self._closed:
            self._file.close()
            self._closed = True

    def __enter__(self) -> "PcapWriter":
        if self._closed:
            raise ValueError("cannot reopen a closed PCAP file")
        return self

    def __exit__(self, exc_type: object, exc_value: object, traceback: object) -> None:
        self.close()

    @staticmethod
    def _timestamp_parts(timestamp: datetime) -> tuple[int, int]:
        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            raise ValueError("timestamp must include timezone information")

        delta = timestamp.astimezone(timezone.utc) - _EPOCH
        seconds = delta.days * 86400 + delta.seconds
        if not 0 <= seconds <= _UINT32_MAX:
            raise ValueError("timestamp seconds must fit in uint32")
        return seconds, delta.microseconds

    def _write(self, data: bytes) -> None:
        written = self._file.write(data)
        if written != len(data):
            raise OSError("could not write complete PCAP data")
