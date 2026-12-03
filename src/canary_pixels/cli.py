"""CLI for Canary Pixels."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from .stego import CanaryError, create_sample_png, embed_canary_png, extract_canary_png


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="canary-pixels", description="Steganographic PNG leak-tracing watermarker.")
    sub = parser.add_subparsers(dest="command")

    mk = sub.add_parser("sample", help="Create a clean sample PNG image.")
    mk.add_argument("output")

    em = sub.add_parser("embed", help="Embed an HMAC-signed recipient canary into a PNG.")
    em.add_argument("input_png")
    em.add_argument("output_png")
    em.add_argument("--recipient", required=True)
    em.add_argument("--key", required=True)

    ex = sub.add_parser("extract", help="Extract and verify the leaked recipient ID from a PNG.")
    ex.add_argument("png")
    ex.add_argument("--key", required=True)

    args = parser.parse_args(list(sys.argv[1:] if argv is None else argv))
    if not args.command:
        parser.print_help()
        return 0

    try:
        if args.command == "sample":
            out = create_sample_png(args.output)
            print(f"Created sample PNG: {out}")
            return 0
        if args.command == "embed":
            info = embed_canary_png(args.input_png, args.output_png, args.recipient, args.key)
            print(json.dumps(info, indent=2))
            return 0
        recipient = extract_canary_png(args.png, args.key)
        print(json.dumps({"verified_recipient": recipient}, indent=2))
        return 0
    except (CanaryError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
