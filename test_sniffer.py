import io
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

from cli import parse_args
from models import CapturedPacket
from sniffer import main, run
from test_decoder import _ipv4, _tcp


def _loopback_packet(payload: bytes, protocol: int) -> CapturedPacket:
    data = (2).to_bytes(4, sys.byteorder) + _ipv4(payload, protocol)
    return CapturedPacket(
        data=data,
        caplen=len(data),
        len=len(data) + 5,
        timestamp=datetime(2026, 12, 16, 7, 8, 9, 123456, tzinfo=timezone.utc),
        interface_name="loopback",
        dlt=0,
    )


class FakeCapture:
    def __init__(self, packets: list[CapturedPacket]) -> None:
        self._packets = packets
        self.closed = False

    def capture(self):
        try:
            yield from self._packets
        finally:
            self.closed = True


class SnifferIntegrationTests(unittest.TestCase):
    def test_counts_only_matching_packets_normalizes_and_writes_pcap(self) -> None:
        udp = (1234).to_bytes(2, "big") + (53).to_bytes(2, "big") + b"\x00\x08\x00\x00"
        tcp = _tcp(flags=0x12)
        capture = FakeCapture(
            [
                _loopback_packet(udp, protocol=17),
                _loopback_packet(tcp, protocol=6),
            ]
        )
        output = []

        with tempfile.TemporaryDirectory() as directory:
            pcap_path = Path(directory) / "capture.pcap"
            args = parse_args(
                [
                    "-i",
                    "loopback",
                    "-c",
                    "1",
                    "-w",
                    str(pcap_path),
                    "--proto",
                    "tcp",
                    "--port",
                    "443",
                ]
            )
            result = run(args, capture=capture, output=_ListOutput(output))
            pcap_data = pcap_path.read_bytes()

        self.assertEqual(result, 1)
        self.assertTrue(capture.closed)
        self.assertEqual(len(output), 1)
        self.assertIn(" TCP ", output[0])

        global_header = struct.unpack("<IHHIIII", pcap_data[:24])
        self.assertEqual(global_header[-1], 1)
        seconds, microseconds, incl_len, orig_len = struct.unpack(
            "<IIII", pcap_data[24:40]
        )
        self.assertEqual(seconds, int(capture._packets[1].timestamp.timestamp()))
        self.assertEqual(microseconds, 123456)
        self.assertEqual(incl_len, len(pcap_data[40:]))
        self.assertEqual(orig_len, capture._packets[1].len + 10)
        self.assertEqual(pcap_data[52:54], b"\x08\x00")

    def test_closes_capture_when_processing_is_interrupted(self) -> None:
        packet = _loopback_packet(_tcp(), protocol=6)

        class InterruptingCapture:
            closed = False

            def capture(self):
                try:
                    yield packet
                    raise KeyboardInterrupt
                finally:
                    self.closed = True

        interrupting_capture = InterruptingCapture()
        with tempfile.TemporaryDirectory() as directory:
            pcap_path = Path(directory) / "capture.pcap"
            args = parse_args(["-i", "loopback", "-w", str(pcap_path)])

            with self.assertRaises(KeyboardInterrupt):
                run(
                    args,
                    capture=interrupting_capture,
                    output=io.StringIO(),
                )

            pcap_data = pcap_path.read_bytes()

        self.assertTrue(interrupting_capture.closed)
        self.assertEqual(len(pcap_data), 24 + 16 + packet.caplen + 10)

    def test_filter_errors_go_to_stderr_without_stdout_output(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = main(["-i", "loopback", "tcp and"])

        self.assertEqual(status, 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("incomplete filter expression", stderr.getvalue())


class _ListOutput:
    def __init__(self, lines: list[str]) -> None:
        self._lines = lines

    def write(self, text: str) -> int:
        self._lines.extend(text.rstrip("\n").split("\n"))
        return len(text)

    def flush(self) -> None:
        pass


if __name__ == "__main__":
    unittest.main()
