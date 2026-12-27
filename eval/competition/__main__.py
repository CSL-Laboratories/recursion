"""Command line of the competition runner (offline conformance fixtures only).

    python -m eval.competition run --arm fixture-arm --k 3 --workers 16 --out receipts.jsonl
    python -m eval.competition run --arm a --k 3 --attribution telemetry --out receipts.jsonl

``run`` plays the fixture reference policy over the four fixture adapters and writes one canonical receipt
per line to ``--out``, created exclusively (an existing file is never overwritten), then prints the
receipts' Merkle root. ``--attribution telemetry`` asks the optional telemetry CLI as a subprocess and
falls back to the local rules (version 1) when it is absent. No result here is a benchmark score.
"""
from __future__ import annotations

import argparse
import os
import sys

from eval.competition import receipt, supervisor
from eval.competition.adapters import ReferencePolicy, all_adapters


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m eval.competition")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="run the fixture suites and write canonical receipts")
    run.add_argument("--arm", required=True)
    run.add_argument("--k", type=int, default=3)
    run.add_argument("--workers", type=int, default=1)
    run.add_argument("--fail-permille", type=int, default=350, help="the fixture policy's seeded failure rate")
    run.add_argument("--attribution", choices=("local", "telemetry"), default="local")
    run.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    if not args.arm or not args.arm.isascii():
        parser.error("--arm must be a non-empty ASCII label")
    if not 0 <= args.fail_permille <= 1000:
        parser.error("--fail-permille must be in 0..1000")
    adapters = all_adapters()
    policy = ReferencePolicy(adapters, fail_permille=args.fail_permille, name=args.arm)
    receipts = supervisor.run_suite(adapters, policy, arm=args.arm, k=args.k, workers=args.workers,
                                    attribution_mode=args.attribution)
    data = b"".join(receipt.canonical_json(r) + b"\n" for r in receipts)
    fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o644)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    passes = sum(1 for r in receipts if r["passed"])
    print(f"receipts {len(receipts)} passed {passes} merkle_root {receipt.merkle_root(receipts)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
