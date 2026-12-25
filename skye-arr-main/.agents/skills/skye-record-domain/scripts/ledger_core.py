"""Local-only Record Domain reference core.

Production deployments must set a ZFS dataset (or inject equivalent snapshot/hold
checkers) and store keyring material outside the ledger dataset. This module has
no network client and never decrypts implicitly.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
import subprocess
import time
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DOMAIN_CHAIN = b"skye-record/v1\x00"
DOMAIN_AAD = b"skye-private-aad/v1\x00"
DOMAIN_WRAP = b"skye-wrap/v1\x00"
GENESIS_HASH = "00" * 32
HOLD_TAG = "skye-record"
REQUIRED_PUBLIC_FIELDS = {
    "schema_version", "tick_id", "observed_wall_ms", "recorded_wall_ms",
    "stance", "chain", "blockchain_health", "capacity", "flows",
    "decision", "lane_safety",
}
HASH_32 = re.compile(r"^[0-9a-f]{64}$")


class LedgerError(Exception):
    pass


class QueryError(LedgerError):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class AuthError(LedgerError):
    pass


def canonical_bytes(value: Any) -> bytes:
    def check(v: Any) -> None:
        if isinstance(v, float):
            raise LedgerError("floats are forbidden in constrained canonical JSON; use integer/decimal strings")
        if isinstance(v, dict):
            if not all(isinstance(k, str) for k in v):
                raise LedgerError("object keys must be strings")
            for item in v.values():
                check(item)
        elif isinstance(v, list):
            for item in v:
                check(item)
        elif v is not None and not isinstance(v, (str, int, bool)):
            raise LedgerError(f"unsupported canonical JSON type: {type(v).__name__}")
    check(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def chain_digest(prev_hash_hex: str, tick_id: int, canonical_body: bytes) -> str:
    return hashlib.sha256(
        DOMAIN_CHAIN + bytes.fromhex(prev_hash_hex) + tick_id.to_bytes(8, "little") + canonical_body
    ).hexdigest()


def public_aad(prev_hash_hex: str, public: dict[str, Any]) -> bytes:
    digest = hashlib.sha256(canonical_bytes({"prev_hash": prev_hash_hex, "public": public})).digest()
    return DOMAIN_AAD + digest


def _default_zfs_runner(args: list[str]) -> subprocess.CompletedProcess[str]:
    # Fixed binary, argument vector only, no shell, bounded runtime, no network API.
    return subprocess.run(["/usr/sbin/zfs", *args], capture_output=True, text=True, timeout=15, check=False)


class Ledger:
    def __init__(
        self,
        root: str | os.PathLike[str],
        *,
        zfs_dataset: str | None = None,
        keyring_path: str | os.PathLike[str] | None = None,
        hold_checker: Callable[[str, str], bool] | None = None,
        snapshot_hook: Callable[[int], str] | None = None,
        allow_non_zfs_for_tests: bool = False,
        clock_ms: Callable[[], int] = lambda: time.time_ns() // 1_000_000,
    ) -> None:
        self.root = Path(root)
        self.entries_dir = self.root / "entries"
        self.entries_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.zfs_dataset = zfs_dataset
        self.keyring_path = Path(keyring_path) if keyring_path else None
        self.hold_checker = hold_checker or self._check_zfs_hold
        self.snapshot_hook = snapshot_hook
        self.allow_non_zfs_for_tests = allow_non_zfs_for_tests
        self.clock_ms = clock_ms
        self.head_path = self.root / "HEAD.json"

    def _path(self, tick_id: int) -> Path:
        return self.entries_dir / f"{tick_id:020d}.json"

    def _load(self, tick_id: int) -> dict[str, Any]:
        raw = self._path(tick_id).read_bytes()
        entry = json.loads(raw)
        if canonical_bytes(entry) != raw:
            raise LedgerError(f"non-canonical entry encoding at tick {tick_id}")
        return entry

    def _last_tick(self) -> tuple[int, str]:
        ids = [int(p.stem) for p in self.entries_dir.glob("*.json") if p.stem.isdigit()]
        if not ids:
            return 0, GENESIS_HASH
        last = max(ids)
        return last, self._load(last)["entry_hash"]

    def _zfs_snapshot(self, tick_id: int) -> str:
        """Idempotently ensure snapshot, exact hold tag, and bookmark exist."""
        if not self.zfs_dataset:
            raise LedgerError("zfs_dataset is not configured")
        name = f"{self.zfs_dataset}@tick-{tick_id:020d}"
        bmark = f"{self.zfs_dataset}#tick-{tick_id:020d}"
        listed = self._zfs_runner(["list", "-H", "-o", "name", name])
        if listed.returncode != 0 or name not in listed.stdout.splitlines():
            snap = self._zfs_runner(["snapshot", name])
            if snap.returncode != 0:
                raise LedgerError(f"zfs snapshot failed: {snap.stderr.strip()}")
        if not self.hold_checker(name, HOLD_TAG):
            hold = self._zfs_runner(["hold", HOLD_TAG, name])
            if hold.returncode != 0 or not self.hold_checker(name, HOLD_TAG):
                raise LedgerError(f"zfs hold failed: {hold.stderr.strip()}")
        blisted = self._zfs_runner(["list", "-t", "bookmark", "-H", "-o", "name", bmark])
        if blisted.returncode != 0 or bmark not in blisted.stdout.splitlines():
            bookmark = self._zfs_runner(["bookmark", name, bmark])
            if bookmark.returncode != 0:
                raise LedgerError(f"zfs bookmark failed: {bookmark.stderr.strip()}")
        return name

    def _zfs_runner(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        return _default_zfs_runner(args)

    def _check_zfs_hold(self, snapshot_name: str, tag: str) -> bool:
        listed = self._zfs_runner(["list", "-H", "-o", "name", snapshot_name])
        if listed.returncode != 0 or snapshot_name not in listed.stdout.splitlines():
            return False
        proc = self._zfs_runner(["holds", "-H", snapshot_name])
        if proc.returncode != 0:
            return False
        return any(line.split("\t") and line.split("\t")[0] == tag for line in proc.stdout.splitlines())

    @staticmethod
    def _validate_public(public: dict[str, Any], expected_tick: int) -> None:
        missing = REQUIRED_PUBLIC_FIELDS - public.keys()
        if missing:
            raise LedgerError(f"missing public fields: {sorted(missing)}")
        if public["tick_id"] != expected_tick or isinstance(public["tick_id"], bool):
            raise LedgerError("tick_id must be the next positive integer")
        forbidden = {"pnl", "fees", "trades_plaintext", "receipts_plaintext", "private", "private_summary"} & public.keys()
        if forbidden:
            raise LedgerError(f"plaintext private fields forbidden: {sorted(forbidden)}")
        # Refuse NaN/Infinity and non-integer monetary floats by requiring integer atomic fields in producers.

    def _keyring(self) -> dict[str, Any]:
        if not self.keyring_path:
            raise AuthError("owner keyring is not configured")
        mode = stat.S_IMODE(os.stat(self.keyring_path).st_mode)
        if os.name == "posix" and mode & 0o077:
            raise AuthError("owner keyring permissions must deny group/world access")
        return json.loads(self.keyring_path.read_text(encoding="utf-8"))

    def _box_private(self, public: dict[str, Any], prev_hash: str, private: dict[str, Any], kid: str) -> dict[str, Any]:
        ring = self._keyring()  # verifies configuration and permissions before encryption
        if kid not in ring["keys"]:
            raise AuthError(f"unknown key id {kid}")
        kek = bytes.fromhex(ring["keys"][kid])
        if len(kek) != 32:
            raise AuthError("KEK must be 256 bits")
        dek = os.urandom(32)
        nonce = os.urandom(12)
        wrapped_nonce = os.urandom(12)
        tick_id = public["tick_id"]
        ciphertext = AESGCM(dek).encrypt(nonce, canonical_bytes(private), public_aad(prev_hash, public))
        wrapped = AESGCM(kek).encrypt(wrapped_nonce, dek, DOMAIN_WRAP + kid.encode() + tick_id.to_bytes(8, "little"))
        return {
            "alg": "A256GCM-ENVELOPE",
            "kid": kid,
            "nonce_hex": nonce.hex(),
            "ciphertext_hex": ciphertext.hex(),
            "wrapped_dek_nonce_hex": wrapped_nonce.hex(),
            "wrapped_dek_hex": wrapped.hex(),
        }

    def append_tick(self, public: dict[str, Any], private: dict[str, Any], *, kid: str, snapshot_name: str | None = None) -> dict[str, Any]:
        """Persist fsynced canonical bytes, then snapshot+hold+bookmark before HEAD advances.

        Any previously orphaned exact tail is recovered (never rewritten) first.
        """
        self.recover_tail()
        last, prev_hash = self._last_tick()
        expected = last + 1
        self._validate_public(public, expected)
        public_copy = json.loads(canonical_bytes(public))
        public_copy["recorded_wall_ms"] = int(public_copy["recorded_wall_ms"])
        private_box = self._box_private(public_copy, prev_hash, private, kid)
        body = {"prev_hash": prev_hash, "public": public_copy, "private_box": private_box}
        entry = dict(body, entry_hash=chain_digest(prev_hash, expected, canonical_bytes(body)))
        path = self._path(expected)
        tmp = self.entries_dir / f".{expected:020d}.{os.getpid()}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(canonical_bytes(entry))
                stream.flush()
                os.fsync(stream.fileno())
            os.link(tmp, path)  # atomic create, never replaces an existing tick
            dir_fd = os.open(self.entries_dir, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            if tmp.exists():
                tmp.unlink()
        actual_snapshot = self._complete_objects(expected, snapshot_name)
        self._write_head(expected, entry["entry_hash"], actual_snapshot)
        return entry

    def _complete_objects(self, tick_id: int, snapshot_name: str | None = None) -> str | None:
        if self.snapshot_hook is not None:
            return self.snapshot_hook(tick_id)
        if self.zfs_dataset:
            return self._zfs_snapshot(tick_id)
        if self.allow_non_zfs_for_tests:
            return snapshot_name
        raise LedgerError("refusing non-ZFS commit outside explicit test mode")

    def recover_tail(self) -> list[int]:
        """Complete ZFS objects for canonical unheaded tail files, advancing HEAD in order."""
        head_tick = json.loads(self.head_path.read_text())["tick_id"] if self.head_path.exists() else 0
        last_file, _ = self._last_tick()
        recovered: list[int] = []
        prev_hash = GENESIS_HASH if head_tick == 0 else self._load(head_tick)["entry_hash"]
        for tick_id in range(head_tick + 1, last_file + 1):
            entry = self._load(tick_id)  # also checks canonical bytes
            body = {"prev_hash": entry["prev_hash"], "public": entry["public"], "private_box": entry["private_box"]}
            if (entry["public"]["tick_id"] != tick_id or entry["prev_hash"] != prev_hash
                    or chain_digest(prev_hash, tick_id, canonical_bytes(body)) != entry["entry_hash"]):
                raise LedgerError(f"refusing recovery of broken hash chain at tick {tick_id}")
            snap = self._complete_objects(tick_id)
            self._write_head(tick_id, entry["entry_hash"], snap)
            recovered.append(tick_id)
            prev_hash = entry["entry_hash"]
        return recovered

    def _write_head(self, tick_id: int, entry_hash: str, snapshot_name: str | None) -> None:
        payload = canonical_bytes({"tick_id": tick_id, "entry_hash": entry_hash, "zfs_snapshot": snapshot_name})
        tmp = self.root / f".HEAD.{os.getpid()}.tmp"
        with open(tmp, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, self.head_path)
        dir_fd = os.open(self.root, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    def _entry(self, tick_id: int) -> dict[str, Any]:
        return self._load(tick_id)  # exact object serialized to disk, never augmented per caller

    def query_snapshot(self, question: str, tick_range: tuple[int, int] | None = None) -> dict[str, Any]:
        ast = compile_question(question, tick_range)
        last, _ = self._last_tick()
        lo = ast["tick_range"][0] if ast["tick_range"] else 1
        hi = ast["tick_range"][1] if ast["tick_range"] else last
        tick_ids: list[int] = []
        for tick_id in range(lo, min(hi, last) + 1):
            public = self._entry(tick_id)["public"]
            if all(_compare(_lookup(public, clause["field"]), clause["op"], clause["value"]) for clause in ast["clauses"]):
                tick_ids.append(tick_id)
        return {"tick_ids": tick_ids, "query_ast": ast}

    def get_decision(self, tick_id: int) -> dict[str, Any]:
        entry = self._entry(tick_id)
        decision = entry["public"]["decision"]
        return {
            "tick_id": tick_id,
            "entry_hash": entry["entry_hash"],
            "equations": decision["equations"],
            "owner_summary": decision["owner_summary"],
            "strategy_score_ppm": decision.get("strategy_score_ppm"),
            "suggested_paths": decision.get("suggested_paths", []),
            "private": "LOCKED",
        }

    def verify_chain(self, start: int, end: int) -> bool:
        if isinstance(start, bool) or isinstance(end, bool) or start < 1 or end < start:
            return False
        try:
            prev_hash = GENESIS_HASH if start == 1 else self._load(start - 1)["entry_hash"]
            for tick_id in range(start, end + 1):
                entry = self._load(tick_id)  # canonical byte check happens here
                if entry["prev_hash"] != prev_hash or entry["public"]["tick_id"] != tick_id:
                    return False
                body = {"prev_hash": entry["prev_hash"], "public": entry["public"], "private_box": entry["private_box"]}
                if chain_digest(prev_hash, tick_id, canonical_bytes(body)) != entry["entry_hash"]:
                    return False
                if self.zfs_dataset:
                    snap = f"{self.zfs_dataset}@tick-{tick_id:020d}"
                    if not self.hold_checker(snap, HOLD_TAG):
                        return False
                elif not self.allow_non_zfs_for_tests:
                    return False
                prev_hash = entry["entry_hash"]
            return True
        except (OSError, ValueError, KeyError, LedgerError, subprocess.SubprocessError):
            return False

    def request_owner_decrypt(self, tick_id: int, owner_token: str) -> dict[str, Any]:
        if not isinstance(owner_token, str) or not (16 <= len(owner_token) <= 512):
            raise AuthError("invalid owner token")
        ring = self._keyring()
        token_hash = sha256_hex(owner_token.encode("utf-8")).encode("ascii")
        grant = None
        for candidate, info in ring["tokens"].items():
            if hmac.compare_digest(candidate.encode("ascii"), token_hash):
                grant = info
                break
        if grant is None:
            raise AuthError("owner authentication failed")
        if grant.get("exp") is not None and int(grant["exp"]) < self.clock_ms() // 1000:
            raise AuthError("owner token expired")
        scopes = grant.get("scopes", [])
        if "decrypt:*" not in scopes and f"decrypt:{tick_id}" not in scopes:
            raise AuthError("owner token lacks scope for tick")
        entry = self._entry(tick_id)
        box = entry["private_box"]
        kid = box["kid"]
        if not grant.get("kids") or kid not in grant["kids"]:
            raise AuthError("owner token not authorized for key id")
        kek = bytes.fromhex(ring["keys"][kid])
        dek = AESGCM(kek).decrypt(
            bytes.fromhex(box["wrapped_dek_nonce_hex"]),
            bytes.fromhex(box["wrapped_dek_hex"]),
            DOMAIN_WRAP + kid.encode() + tick_id.to_bytes(8, "little"),
        )
        try:
            plaintext = AESGCM(dek).decrypt(
                bytes.fromhex(box["nonce_hex"]),
                bytes.fromhex(box["ciphertext_hex"]),
                public_aad(entry["prev_hash"], entry["public"]),
            )
        except InvalidTag as exc:
            raise LedgerError("ciphertext or public binding failed authentication") from exc
        finally:
            dek = b"\x00" * len(dek)  # best-effort local reference only; Python copies cannot be proven wiped
        return {"tick_id": tick_id, "entry_hash": entry["entry_hash"], "private": json.loads(plaintext)}

    def owner_mirror(self, tick_id: int) -> str:
        entry = self._entry(tick_id)
        pub = entry["public"]
        decision = pub["decision"]
        lag = int(pub["blockchain_health"]["slot_lag"])
        safe_decision = str(decision["owner_summary"]).replace("`", "'").replace("\n", " ")[:500]
        bar = "#" * min(20, max(0, lag))
        return (
            f"# Owner mirror — tick {tick_id}\n\n"
            f"Entry: `{entry['entry_hash']}`  \nPrivate PnL/fees/trades/receipts: **LOCKED** (call `request_owner_decrypt` explicitly).\n\n"
            f"## Why\n{safe_decision}\n\n"
            "## Visual blocks (deterministic from this tick)\n"
            "```mermaid\nflowchart LR\n"
            f"  S[\"slot {pub['chain'].get('slot', 'n/a')}\"] --> G{{gate: {'pass' if pub['lane_safety']['gate_pass'] else 'refuse'}}}\n"
            "  G --> D[recorded snapshot]\n```\n\n"
            f"- Slot lag: `{lag}` `{bar}`\n"
            f"- Gate pass: `{pub['lane_safety']['gate_pass']}`\n"
            f"- Strategy score (ppm): `{decision.get('strategy_score_ppm')}`\n"
            f"- Private commitment: `{entry['private_box']['kid']}` (ciphertext only)\n"
        )

    def agent_mirror(self, tick_id: int) -> str:
        pub = self._entry(tick_id)["public"]
        return canonical_bytes({
            "tick_id": tick_id,
            "equations": pub["decision"]["equations"],
            "metrics": pub["blockchain_health"],
            "lane_safety": pub["lane_safety"],
            "capacity": pub["capacity"],
            "private": "LOCKED",
        }).decode("utf-8")


def _lookup(obj: dict[str, Any], dotted: str) -> Any:
    cur: Any = obj
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _compare(actual: Any, op: str, value: Any) -> bool:
    if actual is None:
        return False
    try:
        if op == "==": return actual == value
        if op == "!=": return actual != value
        if op == ">": return actual > value
        if op == ">=": return actual >= value
        if op == "<": return actual < value
        if op == "<=": return actual <= value
    except TypeError:
        return False
    return False


def _ppm(token: str) -> int:
    try:
        dec = Decimal(token)
    except InvalidOperation as exc:
        raise QueryError("invalid_number", token) from exc
    scaled = dec * (1_000_000 if dec <= 1 else 1)
    if scaled != scaled.to_integral_value():
        raise QueryError("non_integral_ppm", token)
    return int(scaled)


def compile_question(question: str, tick_range: tuple[int, int] | None = None) -> dict[str, Any]:
    """Strictly compile known English grammar to an allowlisted predicate AST.

    Unknown residual tokens reject the whole query (no shotgun partial execution).
    Encrypted PnL/fee/receipt fields are never decrypted to satisfy a query.
    """
    text = question.lower().strip()
    if re.search(r"\b(pnl|p&l|profit|loss|fees paid|fee paid|charged fee|receipts?)\b", text):
        raise QueryError("encrypted_field_query", "use non-private predicates, then explicitly decrypt selected ticks")
    clauses: list[dict[str, Any]] = []
    spans: list[tuple[int, int]] = []

    def add(m: re.Match[str], field: str, op: str, conv: Callable[[str], Any] = int) -> None:
        clauses.append({"field": field, "op": op, "value": conv(m.group(1))})
        spans.append(m.span())

    patterns = [
        (r"(?:slot lag|lag)\s*(>=|<=|>|<|above|over|at least|below|under|at most)\s*(\d+)", "blockchain_health.slot_lag", "num"),
        (r"(?:drops?|drop count)\s*(>=|<=|>|<|above|over|at least|below|under|at most)\s*(\d+)", "blockchain_health.drop_count", "num"),
        (r"(?:jams?|jam count)\s*(>=|<=|>|<|above|over|at least|below|under|at most)\s*(\d+)", "blockchain_health.jam_count", "num"),
        (r"strategy score\s*(>=|<=|>|<|above|over|at least|below|under|at most)\s*(0?\.\d+|\d+(?:\.\d+)?)", "decision.strategy_score_ppm", "ppm"),
    ]
    opmap = {"above": ">", "over": ">", "at least": ">=", "below": "<", "under": "<", "at most": "<="}
    for pattern, field, kind in patterns:
        for m in re.finditer(pattern, text):
            op = opmap.get(m.group(1), m.group(1))
            val = _ppm(m.group(2)) if kind == "ppm" else int(m.group(2))
            clauses.append({"field": field, "op": op, "value": val})
            spans.append(m.span())
    for m in re.finditer(r"(?:ticks?\s+)?(\d+)\s+(?:to|through|-)\s*(\d+)", text):
        a, b = int(m.group(1)), int(m.group(2))
        if tick_range:
            tick_range = (max(tick_range[0], a), min(tick_range[1], b))
        else:
            tick_range = (a, b)
        spans.append(m.span())
    for m in re.finditer(r"\b(paper|observe|live)\s+(?:stance|mode)\b|\bstance\s+(?:is\s+)?(paper|observe|live)\b", text):
        mode = m.group(1) or m.group(2)
        clauses.append({"field": "stance.mode", "op": "==", "value": mode})
        spans.append(m.span())
    for m in re.finditer(r"\b(gate failed|failed lane|lane failed|refused)\b", text):
        clauses.append({"field": "lane_safety.gate_pass", "op": "==", "value": False})
        spans.append(m.span())

    residual_chars = []
    cursor = 0
    for start, end in sorted(spans):
        if start >= cursor:
            residual_chars.append(text[cursor:start])
            cursor = end
    residual_chars.append(text[cursor:])
    residual = " ".join("".join(residual_chars).split())
    residual_clean = re.sub(r"\b(show me|show|find|list|decisions?|ticks?|where|with|and|or|the|in|on|range|all)\b", " ", residual)
    residual_clean = re.sub(r"[\s,;:()\[\]]+", " ", residual_clean).strip()
    all_allowed = residual_clean in ("", "all")
    if tick_range is not None:
        if len(tick_range) != 2 or tick_range[0] < 1 or tick_range[1] < tick_range[0]:
            raise QueryError("invalid_tick_range", repr(tick_range))
    if residual_clean and not all_allowed:
        raise QueryError("unparsed_terms", residual_clean)
    if not clauses and tick_range is None and residual_clean not in ("", "all"):
        raise QueryError("unbounded_query", "supply predicates, an explicit tick range, or 'all'")
    if tick_range and tick_range[0] > tick_range[1]:
        raise QueryError("empty_tick_intersection", repr(tick_range))
    return {"tick_range": list(tick_range) if tick_range else None, "clauses": clauses}
