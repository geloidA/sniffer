import argparse
import sys
from contextlib import ExitStack, closing
from typing import Sequence, TextIO

from capture import CaptureConfig, NpcapCapture
from cli import parse_args
from decoder import decode_packet, normalize_captured_packet
from filtering import PacketFilter
from models import PacketCapture
from pcap_writer import PcapWriter
from presenter import present_packet


def run(
    args: argparse.Namespace,
    capture: PacketCapture | None = None,
    output: TextIO | None = None,
) -> int:
    packet_filter = PacketFilter(
        protocol=args.proto,
        host=args.host,
        port=args.port,
        expression=args.expression,
    )
    capture_backend = (
        capture
        if capture is not None
        else NpcapCapture(CaptureConfig(tuple(args.interfaces)))
    )
    processed_count = 0

    with ExitStack() as stack:
        writer = stack.enter_context(PcapWriter(args.write)) if args.write else None
        packets = stack.enter_context(closing(capture_backend.capture()))

        for captured in packets:
            normalized = normalize_captured_packet(captured)
            decoded = decode_packet(normalized)
            if not packet_filter.matches(decoded):
                continue

            if writer is not None:
                writer.write_packet(
                    normalized.data,
                    normalized.timestamp,
                    orig_len=normalized.len,
                )
            present_packet(
                normalized,
                decoded,
                verbose=args.verbose,
                hex_dump=args.hex,
                output=output,
            )
            processed_count += 1
            if args.count is not None and processed_count >= args.count:
                break

    return processed_count


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = parse_args(argv)
        run(args)
    except KeyboardInterrupt:
        return 130
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"sniffer: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
