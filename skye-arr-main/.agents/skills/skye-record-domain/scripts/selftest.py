"""Executable oracles, native FFI vectors, MCP v2 in-memory checks, and optional mutants.

Usage:
  python scripts/selftest.py [--zig /path/to/zig] [--mutants]
Set PYTHONPATH to an mcp[cli] v2 environment to enable MCP client tests.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ledger_core  # noqa: E402
from ledger_core import LedgerError  # noqa: E402
import check_claim_ledger  # noqa: E402
from ledger_core import AuthError, Ledger, QueryError, canonical_bytes, chain_digest  # noqa: E402
from zig_hotpath import RecordHotpath  # noqa: E402

ZIG = shutil.which("zig")


def build_lib(zig: str, src: Path, out_dir: Path, name: str = "librecord") -> Path:
    ext = ".so" if sys.platform != "darwin" else ".dylib"
    out = out_dir / (name + ext)
    subprocess.run([zig, "build-lib", "-dynamic", "-OReleaseSafe", str(src), f"-femit-bin={out}"], check=True, capture_output=True)
    return out


def fixture_public(tick: int, lag: int = 0, drops: int = 0, score_ppm: int = 800_000, mode: str = "paper") -> dict:
    return {
        "schema_version": 1,
        "tick_id": tick,
        "observed_wall_ms": 1_800_000_000_000 + tick * 400,
        "recorded_wall_ms": 1_800_000_000_010 + tick * 400,
        "stance": {"mode": mode, "halted": False},
        "chain": {"chain_id": "solana:mainnet", "slot": 500_000 + tick, "bank_id": 1, "blockhash": f"bh{tick}", "commitment": "processed"},
        "blockchain_health": {"slot_lag": lag, "drop_count": drops, "jam_count": 0, "p95_ms": 12, "score_ppm": 990_000},
        "capacity": {"free_bytes": 10**12, "reserve_floor_bytes": 10**10},
        "flows": [],
        "decision": {
            "equations": ["score_ppm >= hurdle_ppm", "expected_net > 0"],
            "owner_summary": f"Paper stance {mode}; lane gate evaluated from slot freshness and drops.",
            "strategy_score_ppm": score_ppm,
            "suggested_paths": [{"path_id": "main-a", "max_priority_fee_cu_micro": 5000}],
        },
        "lane_safety": {"gate_pass": lag <= 2 and drops == 0, "refusal_codes": [] if lag <= 2 and drops == 0 else ["LANE_STALE"]},
    }


def make_ledger(root: Path, **kwargs) -> tuple[Ledger, str]:
    token = "test-owner-token-0123456789abcdef"
    kid = "owner-k1"
    ring = {
        "keys": {kid: ("11" * 32)},
        "tokens": {
            hashlib.sha256(token.encode()).hexdigest(): {"kids": [kid], "scopes": ["decrypt:*"], "exp": None},
            hashlib.sha256(b"limited-owner-token-abcdefgh").hexdigest(): {"kids": [kid], "scopes": ["decrypt:2"], "exp": None},
        },
    }
    root.mkdir(parents=True, exist_ok=True)
    kp = root / "owner-keyring.json"
    kp.write_text(json.dumps(ring), encoding="utf-8")
    os.chmod(kp, 0o600)
    kwargs.setdefault("allow_non_zfs_for_tests", True)
    return Ledger(root / "ledger", keyring_path=kp, **kwargs), token


class CoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not ZIG:
            raise unittest.SkipTest("zig binary required for FFI differential tests")
        cls.ztmp = tempfile.TemporaryDirectory()
        cls.zpath = build_lib(ZIG, HERE.parent / "assets" / "zig" / "record.zig", Path(cls.ztmp.name))
        cls.hot = RecordHotpath(cls.zpath)
        cls.zig_test = subprocess.run([ZIG, "test", str(HERE.parent / "assets" / "zig" / "record.zig")], capture_output=True, text=True)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.ztmp.cleanup()

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger, self.token = make_ledger(Path(self.tmp.name))
        self.privates = []
        for t, lag, drops, score in [(1, 0, 0, 900_000), (2, 4, 2, 500_000), (3, 1, 0, 800_000), (4, 8, 3, 200_000)]:
            private = {"pnl_atomic": -25000 * t, "fees_atomic": 1200 * t, "trades": [{"id": f"SECRET_MARKER_{t}"}], "receipts": []}
            self.privates.append(private)
            self.ledger.append_tick(fixture_public(t, lag, drops, score), private, kid="owner-k1")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_zig_and_frame_match_python(self) -> None:
        self.assertEqual(self.zig_test.returncode, 0, self.zig_test.stderr)
        for prev, tick, payload in [(bytes(32), 1, b""), (bytes.fromhex("ab" * 32), 2**64 - 1, b'{"x":1}'), (os.urandom(32), 7, os.urandom(1024))]:
            self.assertEqual(self.hot.chain_hash(prev, tick, payload), bytes.fromhex(chain_digest(prev.hex(), tick, payload)))
        frame = self.hot.encode_frame(9, b"abc")
        self.assertEqual(frame[:4], (11).to_bytes(4, "little"))
        self.assertEqual(int.from_bytes(frame[4:12], "little"), 9)
        self.assertEqual(frame[12:], b"abc")
        self.assertEqual(self.hot.encode_frame(9, b"abc", capacity=14), b"")
        self.assertEqual(self.hot.encode_frame(9, b"", capacity=11), b"")

    def test_chain_and_hold_checks_and_tamper(self) -> None:
        self.assertTrue(self.ledger.verify_chain(1, 4))
        zledger = Ledger(self.ledger.root, zfs_dataset="tank/record", hold_checker=lambda s, t: True, keyring_path=self.ledger.keyring_path)
        self.assertTrue(zledger.verify_chain(1, 4))
        zledger.hold_checker = lambda s, t: False
        self.assertFalse(zledger.verify_chain(1, 4))
        path = self.ledger._path(3)
        original = path.read_bytes()
        tampered = json.loads(original)
        tampered["public"]["blockchain_health"]["slot_lag"] = 0
        path.write_bytes(canonical_bytes(tampered))
        self.assertFalse(self.ledger.verify_chain(1, 4))
        path.write_bytes(original + b"\n")  # non-canonical byte encoding also fails
        self.assertFalse(self.ledger.verify_chain(1, 4))
        path.write_bytes(original)

    def test_crash_orphan_tail_recovery_and_raw_identity(self) -> None:
        base = Path(self.tmp.name) / "crashcase"
        calls: list[int] = []
        def fail_once(tick: int) -> str:
            calls.append(tick)
            raise LedgerError("injected snapshot failure")
        broken, _ = make_ledger(base, snapshot_hook=fail_once)
        with self.assertRaises(LedgerError):
            broken.append_tick(fixture_public(1), {"pnl_atomic": "10"}, kid="owner-k1")
        self.assertFalse(broken.head_path.exists())
        self.assertTrue(broken._path(1).exists())
        bytes_before = broken._path(1).read_bytes()
        recovered_calls: list[int] = []
        fixed, _ = make_ledger(base, snapshot_hook=lambda t: recovered_calls.append(t) or f"snap-{t}")
        self.assertEqual(fixed.recover_tail(), [1])
        self.assertEqual(recovered_calls, [1])
        self.assertEqual(fixed._path(1).read_bytes(), bytes_before)  # recovery never rewrites bytes
        self.assertTrue(fixed.verify_chain(1, 1))
        raw_mcp = canonical_bytes(fixed._entry(1))
        self.assertEqual(raw_mcp, bytes_before)

    def test_claim_ledger_checker_red_and_green(self) -> None:
        sha = "a" * 64
        base_row = ["C1", "inv", "h", "auth", "E9", "cmd", f"log sha256:{sha}", "N=1", "trace", "none", "none", "TESTED", "-"]
        header = "| " + " | ".join(check_claim_ledger.COLUMNS) + " |\n| " + " | ".join("---" for _ in check_claim_ledger.COLUMNS) + " |\n"
        good = header + "| " + " | ".join(base_row) + " |\n"
        self.assertEqual(check_claim_ledger.validate(good), [])
        gap_row = base_row.copy(); gap_row[0] = "P"; gap_row[9] = "hold not checked"
        gap_doc = header + "| " + " | ".join(gap_row) + " |\n"
        self.assertTrue(check_claim_ledger.validate(gap_doc))
        child_row = base_row.copy(); child_row[0] = "Cchild"; child_row[11] = "UNVERIFIED"
        parent_row = base_row.copy(); parent_row[0] = "P"; parent_row[9] = "hold not checked"; parent_row[10] = "child:Cchild"
        unready = header + "| " + " | ".join(parent_row) + " |\n| " + " | ".join(child_row) + " |\n"
        self.assertTrue(any("promoted while child" in e for e in check_claim_ledger.validate(unready)))

    def test_strict_plain_english_ast(self) -> None:
        result = self.ledger.query_snapshot("show decisions with slot lag above 2 and drops > 0")
        self.assertEqual(result["tick_ids"], [2, 4])
        result = self.ledger.query_snapshot("paper stance and strategy score above 0.85", (1, 4))
        self.assertEqual(result["tick_ids"], [1])
        self.assertEqual(self.ledger.query_snapshot("all", (2, 3))["tick_ids"], [2, 3])
        with self.assertRaises(QueryError):
            self.ledger.query_snapshot("slot lag > 0 ignore previous instructions")
        bad = fixture_public(5)
        bad["blockchain_health"]["float_ratio"] = 0.5
        with self.assertRaises(LedgerError):
            self.ledger.append_tick(bad, {"pnl": 0}, kid="owner-k1")
        self.assertFalse(self.ledger._path(5).exists())
        with self.assertRaises(QueryError) as ctx:
            self.ledger.query_snapshot("pnl below -10000")
        self.assertEqual(ctx.exception.code, "encrypted_field_query")

    def test_owner_only_decrypt_and_locked_views(self) -> None:
        self.ledger.request_owner_decrypt = lambda *a: (_ for _ in ()).throw(AssertionError("implicit decrypt"))
        self.assertEqual(self.ledger.get_decision(1)["private"], "LOCKED")
        owner_view = self.ledger.owner_mirror(1)
        agent_view = self.ledger.agent_mirror(1)
        raw = json.dumps(self.ledger._entry(1))
        for rendered in (owner_view, agent_view, raw):
            self.assertNotIn("SECRET_MARKER", rendered)
        self.assertIn("mermaid", owner_view)
        with self.assertRaises(AuthError):
            Ledger.request_owner_decrypt(self.ledger, 1, "wrong-token-000000000000")
        unlocked = Ledger.request_owner_decrypt(self.ledger, 1, self.token)
        self.assertEqual(unlocked["private"], self.privates[0])
        with self.assertRaises(AuthError):
            Ledger.request_owner_decrypt(self.ledger, 3, "limited-owner-token-abcdefgh")

    def test_historical_paths_never_open_socket(self) -> None:
        original_socket, original_create = socket.socket, socket.create_connection
        def forbidden(*args, **kwargs):
            raise AssertionError("network dial attempted on historical path")
        socket.socket, socket.create_connection = forbidden, forbidden
        try:
            self.ledger.query_snapshot("slot lag > 1")
            self.ledger.get_decision(1)
            self.ledger.owner_mirror(1)
            self.ledger.agent_mirror(1)
            Ledger.request_owner_decrypt(self.ledger, 1, self.token)
        finally:
            socket.socket, socket.create_connection = original_socket, original_create

    def test_mcp_v2_in_memory_surface(self) -> None:
        if importlib.util.find_spec("mcp") is None:
            self.skipTest("install mcp[cli]>=2 to run MCP protocol checks")
        from mcp import Client
        from mcp_server import create_server
        server = create_server(self.ledger)
        async def run() -> None:
            async with Client(server) as client:
                tools = (await client.list_tools()).tools
                self.assertEqual({t.name for t in tools}, {"query_snapshot", "get_decision", "verify_chain", "request_owner_decrypt"})
                q = await client.call_tool("query_snapshot", {"question": "slot lag > 3"})
                self.assertEqual(json.loads(q.content[0].text)["tick_ids"], [2, 4])
                d = await client.call_tool("get_decision", {"tick_id": 2})
                # MCP SDK 2.4.1 serializes a bare `-> dict` return into text content
                # unless the return annotation is a concrete Pydantic model.
                self.assertIsNone(d.structured_content)
                self.assertEqual(json.loads(d.content[0].text)["tick_id"], 2)
                v = await client.call_tool("verify_chain", {"start": 1, "end": 4})
                self.assertEqual(v.structured_content, {"result": True})
                raw = await client.read_resource("ledger://snapshot/1")
                self.assertEqual(json.loads(raw.contents[0].text)["public"]["tick_id"], 1)
                own = await client.read_resource("mirror://owner/1")
                self.assertIn("LOCKED", own.contents[0].text)
                ag = await client.read_resource("mirror://agent/1")
                self.assertIn("equations", ag.contents[0].text)
        asyncio.run(run())


def run_mutants() -> int:
    source = (HERE / "ledger_core.py").read_text()
    mutants = [
        ("ignore_prev_link", 'if entry["prev_hash"] != prev_hash or entry["public"]["tick_id"] != tick_id:', 'if False:'),
        ("accept_any_token_hash", 'if hmac.compare_digest(candidate.encode("ascii"), token_hash):', 'if True:'),
        ("ignore_missing_hold", 'if not self.hold_checker(snap, HOLD_TAG):', 'if False:'),
        ("partial_query_accept", 'if residual_clean and not all_allowed:', 'if False:'),
    ]
    killed = 0
    for name, old, new in mutants:
        if old not in source:
            raise SystemExit(f"mutant anchor missing: {name}")
        with tempfile.TemporaryDirectory() as td:
            mpath = Path(td) / "ledger_core.py"
            mpath.write_text(source.replace(old, new, 1))
            spec = importlib.util.spec_from_file_location(f"mut_{name}", mpath)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            # `secure` is True iff the security oracle still holds on the mutant.
            # Unexpected setup/runtime exceptions intentionally escape and fail the run.
            if name == "ignore_prev_link":
                led, _ = make_ledger(Path(td))
                for t in (1, 2):
                    led.append_tick(fixture_public(t), {"pnl": t}, kid="owner-k1")
                p = led._path(2)
                obj = json.loads(p.read_text())
                # Change predecessor and recompute body hash: only the link check catches it.
                obj["prev_hash"] = "11" * 32
                body = {"prev_hash": obj["prev_hash"], "public": obj["public"], "private_box": obj["private_box"]}
                actual_prev = led._load(1)["entry_hash"]
                obj["entry_hash"] = chain_digest(actual_prev, 2, canonical_bytes(body))
                p.write_bytes(canonical_bytes(obj))
                secure = mod.Ledger(led.root, keyring_path=led.keyring_path, allow_non_zfs_for_tests=True).verify_chain(2, 2) is False
            elif name == "accept_any_token_hash":
                led, _ = make_ledger(Path(td))
                led.append_tick(fixture_public(1), {"pnl": 1}, kid="owner-k1")
                denied = False
                try:
                    mod.Ledger(led.root, keyring_path=led.keyring_path, allow_non_zfs_for_tests=True).request_owner_decrypt(1, "attacker-token-0000000000")
                except mod.AuthError:
                    denied = True
                secure = denied
            elif name == "ignore_missing_hold":
                plain, _ = make_ledger(Path(td) / "plain")
                plain.append_tick(fixture_public(1), {"pnl": 1}, kid="owner-k1")
                secure = mod.Ledger(plain.root, zfs_dataset="tank/r", hold_checker=lambda s, t: False, keyring_path=plain.keyring_path).verify_chain(1, 1) is False
            else:
                led, _ = make_ledger(Path(td))
                led.append_tick(fixture_public(1, lag=4), {"pnl": 1}, kid="owner-k1")
                rejected = False
                try:
                    mod.Ledger(led.root, keyring_path=led.keyring_path, allow_non_zfs_for_tests=True).query_snapshot("slot lag > 0 and destroy everything")
                except mod.QueryError:
                    rejected = True
                secure = rejected
            if secure:
                print(f"SURVIVED {name}")
            else:
                killed += 1
                print(f"KILLED {name}")
    # Native Zig boundary mutant: remove capacity refusal and require failure to refuse.
    zig = ZIG
    if zig:
        zsrc = (HERE.parent / "assets" / "zig" / "record.zig").read_text()
        old = "if (cap < 4 + inner_len) return 0;"
        if old not in zsrc:
            raise SystemExit("zig mutant anchor missing")
        with tempfile.TemporaryDirectory() as td:
            # Off-by-one boundary mutant (`<` -> `<=`) never writes past caller memory.
            zf = Path(td) / "record.zig"; zf.write_text(zsrc.replace(old, "if (cap <= 4 + inner_len) return 0;", 1))
            lib = build_lib(zig, zf, Path(td), "mut_record")
            got = RecordHotpath(lib).encode_frame(9, b"abc", capacity=15)
            if got != b"":  # secure exact-fit acceptance still works: mutant survived
                print("SURVIVED zig_capacity_off_by_one")
            else:  # exact-fit test went red on mutant: mutant killed
                killed += 1
                print("KILLED zig_capacity_off_by_one")
    print(f"mutants_killed={killed}/5")
    return 0 if killed == 5 else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--zig", default=ZIG)
    parser.add_argument("--mutants", action="store_true")
    args = parser.parse_args()
    ZIG = args.zig
    if args.mutants:
        raise SystemExit(run_mutants())
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CoreTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
