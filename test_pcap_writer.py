import struct
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from decoder import normalize_ethernet_frame
from models import CapturedPacket
from pcap_writer import PcapWriter


class PcapWriterTests(unittest.TestCase):
    def test_writes_normalized_loopback_frame_as_ethernet_pcap(self) -> None:
        loopback_payload = b"\x45\x00payload"
        loopback_data = (2).to_bytes(4, sys.byteorder) + loopback_payload
        packet = CapturedPacket(
            data=loopback_data,
            caplen=len(loopback_data),
            len=len(loopback_data) + 10,
            timestamp=datetime(2026, 12, 16, 7, 0, 1, 234567, tzinfo=timezone.utc),
            interface_name="loopback",
            dlt=0,
        )
        frame = normalize_ethernet_frame(packet)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.pcap"
            with PcapWriter(path) as writer:
                writer.write_packet(frame, packet.timestamp)

            data = path.read_bytes()

        global_header = struct.unpack("<IHHIIII", data[:24])
        self.assertEqual(global_header, (0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))

        seconds, microseconds, incl_len, orig_len = struct.unpack(
            "<IIII", data[24:40]
        )
        self.assertEqual(seconds, int(packet.timestamp.timestamp()))
        self.assertEqual(microseconds, 234567)
        self.assertEqual(incl_len, len(frame))
        self.assertEqual(orig_len, len(frame))
        self.assertEqual(data[40:], frame)
        self.assertEqual(frame[12:14], b"\x08\x00")

    def test_records_supplied_normalized_original_length_and_closes(self) -> None:
        timestamp = datetime(2026, 1, 1, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.pcap"
            writer = PcapWriter(path)
            writer.write_packet(b"\x00" * 14, timestamp, orig_len=20)
            writer.close()

            with self.assertRaisesRegex(ValueError, "closed PCAP"):
                writer.write_packet(b"\x00" * 14, timestamp)

            packet_header = path.read_bytes()[24:40]

        _, _, incl_len, orig_len = struct.unpack("<IIII", packet_header)
        self.assertEqual((incl_len, orig_len), (14, 20))

    def test_context_manager_closes_after_keyboard_interrupt(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.pcap"
            with self.assertRaises(KeyboardInterrupt):
                with PcapWriter(path):
                    raise KeyboardInterrupt

            self.assertEqual(len(path.read_bytes()), 24)

    def test_rejects_invalid_timestamp_and_lengths(self) -> None:
        timestamp = datetime(2026, 1, 1, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.pcap"
            with PcapWriter(path) as writer:
                with self.assertRaisesRegex(ValueError, "timezone"):
                    writer.write_packet(b"frame", datetime(2026, 1, 1))
                with self.assertRaisesRegex(ValueError, "orig_len"):
                    writer.write_packet(b"frame", timestamp, orig_len=4)


if __name__ == "__main__":
    unittest.main()
