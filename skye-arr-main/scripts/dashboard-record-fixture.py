#!/usr/bin/env python3
"""Seed a labeled FIXTURE skye-record ledger for the dashboard.

Hashes are real SHA-256 values from ledger_core.Ledger.append_tick.
Market fields inside the ticks are test values. The FIXTURE marker is written
in the ledger root so every UI surface can label the data.
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent / ".agents" / "skills" / "skye-record-domain" / "scripts"
sys.path.insert(0, str(SKILL))
import selftest  # noqa: E402
from ledger_core import Ledger  # noqa: E402


def seed(root: Path, ticks: int) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    led, token = selftest.make_ledger(root)
    _ = token
    for i in range(1, ticks + 1):
        public = selftest.fixture_public(i, lag=0, drops=0, score_ppm=800_000, mode="paper")
        public["recorded_wall_ms"] = int(time.time() * 1000)
        public["observed_wall_ms"] = public["recorded_wall_ms"]
        private = {"pnl_atomic": 0, "fees_atomic": 0, "trades": [], "receipts": []}
        led.append_tick(public, private, kid="owner-k1")
    marker = led.root / "FIXTURE"
    marker.write_text("FIXTURE\n", encoding="utf-8")
    return led.root


def follow(led: Ledger, n: int, interval: float) -> None:
    last = 0
    if (led.root / "HEAD.json").exists():
        import json
        last = json.loads((led.root / "HEAD.json").read_text()).get("tick_id", 0)
    for i in range(1, n + 1):
        time.sleep(interval)
        tid = last + i
        public = selftest.fixture_public(tid, lag=0, drops=0, score_ppm=800_000, mode="paper")
        public["recorded_wall_ms"] = int(time.time() * 1000)
        public["observed_wall_ms"] = public["recorded_wall_ms"]
        private = {"pnl_atomic": 0, "fees_atomic": 0, "trades": [], "receipts": []}
        led.append_tick(public, private, kid="owner-k1")


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--root", required=True)
    p.add_argument("--ticks", type=int, default=11)
    p.add_argument("--follow", type=int, default=0)
    p.add_argument("--interval", type=float, default=2.0)
    args = p.parse_args()
    ledger_root = seed(Path(args.root), args.ticks)
    print(f"FIXTURE ledger {ledger_root} ticks={args.ticks}")
    if args.follow:
        led = Ledger(ledger_root, allow_non_zfs_for_tests=True, keyring_path=Path(args.root) / "owner-keyring.json")
        follow(led, args.follow, args.interval)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
