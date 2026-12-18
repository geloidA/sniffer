import ctypes as ct
import os
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Generator

import libpcap as pcap

from models import CapturedPacket


@dataclass(frozen=True)
class NetworkInterface:
    name: str
    description: str | None


@dataclass(frozen=True)
class CaptureConfig:
    interfaces: tuple[str, ...]
    packet_count: int | None = None
    snapshot_length: int = 65535
    promiscuous: bool = True
    timeout_ms: int = 1000

    def __post_init__(self) -> None:
        if not self.interfaces or any(not name for name in self.interfaces):
            raise ValueError("at least one non-empty interface name is required")
        if self.packet_count is not None and self.packet_count < 1:
            raise ValueError("packet_count must be a positive integer")
        if self.snapshot_length < 1:
            raise ValueError("snapshot_length must be a positive integer")
        if self.timeout_ms < 0:
            raise ValueError("timeout_ms cannot be negative")


def list_interfaces() -> tuple[NetworkInterface, ...]:
    devices = ct.POINTER(pcap.pcap_if_t)()
    error_buffer = ct.create_string_buffer(pcap.PCAP_ERRBUF_SIZE)
    try:
        status = pcap.findalldevs(ct.byref(devices), error_buffer)
        if status != 0:
            message = error_buffer.value.decode(errors="replace")
            raise OSError(f"pcap_findalldevs failed: {message}")

        interfaces: list[NetworkInterface] = []
        current = devices
        while current:
            device = current.contents
            if not device.name:
                raise RuntimeError("Npcap returned an interface without a name")
            interfaces.append(
                NetworkInterface(
                    name=os.fsdecode(device.name),
                    description=(
                        device.description.decode(errors="replace")
                        if device.description
                        else None
                    ),
                )
            )
            current = device.next
        return tuple(interfaces)
    finally:
        if devices:
            pcap.freealldevs(devices)


class NpcapCapture:
    _POLL_INTERVAL_SECONDS = 0.01

    def __init__(self, config: CaptureConfig) -> None:
        self._config = config

    def capture(self) -> Generator[CapturedPacket, None, None]:
        handles: list[tuple[str, ct._Pointer[pcap.pcap_t], int]] = []
        try:
            self.configure_handlers(handles)

            captured_count = 0
            while (
                self._config.packet_count is None
                or captured_count < self._config.packet_count
            ):
                received_packet = False
                for interface_name, handle, datalink in handles:
                    if (
                        self._config.packet_count is not None
                        and captured_count >= self._config.packet_count
                    ):
                        break

                    header_pointer = ct.POINTER(pcap.pkthdr)()
                    data_pointer = ct.POINTER(ct.c_ubyte)()
                    status = pcap.next_ex(
                        handle,
                        ct.byref(header_pointer),
                        ct.byref(data_pointer),
                    )
                    if status == 0:
                        continue
                    if status == pcap.PCAP_ERROR_BREAK:
                        raise RuntimeError(
                            f"capture stopped unexpectedly on {interface_name!r}"
                        )
                    if status < 0:
                        raise RuntimeError(
                            f"packet capture failed on {interface_name!r}: "
                            f"{self._handle_error(handle)}"
                        )
                    if not header_pointer:
                        raise RuntimeError(
                            f"Npcap returned no packet header for {interface_name!r}"
                        )

                    header = header_pointer.contents
                    data = (
                        ct.string_at(data_pointer, header.caplen)
                        if header.caplen
                        else b""
                    )
                    timestamp = datetime.fromtimestamp(
                        header.ts.tv_sec,
                        tz=timezone.utc,
                    ).replace(microsecond=header.ts.tv_usec)
                    captured_count += 1
                    received_packet = True
                    yield CapturedPacket(
                        data=data,
                        caplen=header.caplen,
                        len=header.len,
                        timestamp=timestamp,
                        interface_name=interface_name,
                        dlt=datalink,
                    )

                if not received_packet:
                    time.sleep(self._POLL_INTERVAL_SECONDS)
        finally:
            for _, handle, _ in handles:
                pcap.close(handle)

    def configure_handlers(self, handles):
        for interface_name in self._config.interfaces:
            error_buffer = ct.create_string_buffer(pcap.PCAP_ERRBUF_SIZE)
            handle = pcap.open_live(
                    os.fsencode(interface_name),
                    self._config.snapshot_length,
                    int(self._config.promiscuous),
                    self._config.timeout_ms,
                    error_buffer,
                )
            if not handle:
                message = error_buffer.value.decode(errors="replace")
                raise OSError(
                        f"could not open interface {interface_name!r}: {message}"
                    )

            handles.append((interface_name, handle, -1))
            datalink = pcap.datalink(handle)
            if datalink < 0:
                raise RuntimeError(
                        f"pcap_datalink failed for {interface_name!r}: "
                        f"{self._handle_error(handle)}"
                    )

            error_buffer = ct.create_string_buffer(pcap.PCAP_ERRBUF_SIZE)
            if pcap.setnonblock(handle, 1, error_buffer) < 0:
                message = error_buffer.value.decode(errors="replace")
                raise RuntimeError(
                        f"could not enable non-blocking capture for "
                        f"{interface_name!r}: {message}"
                    )

            handles[-1] = (interface_name, handle, datalink)

    @staticmethod
    def _handle_error(handle: ct._Pointer[pcap.pcap_t]) -> str:
        message = pcap.geterr(handle)
        return message.decode(errors="replace") if message else "unknown libpcap error"
