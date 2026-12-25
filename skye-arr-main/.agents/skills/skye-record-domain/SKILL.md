---
name: skye-record-domain
description: >-
  Record Domain package for SkyeRay's permanent, verifiable memory, including lane safety, RPC flightwatch, ZFS permanence, and RL-cohort checks.
---

# SkyeRay Record Domain

## Mission and non-negotiables

Build the Record Domain as SkyeRay's permanent, verifiable memory. Deliver working code, deterministic oracles, traces, killed mutants, and an honest claim ledger—never prose-only architecture claims.

- Treat the **local ledger and held ZFS snapshots** as source of truth. An LLM reads derived tool results; its prose never overrides stored entries.
- Keep historical MCP tools/resources **offline**: local files and local ZFS state only. Dial external blockchains only from real-time producers through the health-scored transport, and record every RPC/stream flow.
- Capture full environment ticks with **bi-temporal permanence and no pruning**: never overwrite an earlier tick to change confirmation, PnL, or strategy score. Append linked corrections/transitions.
- Encrypt PnL, charged fees, trades, and receipts. Never auto-decrypt to answer a query, populate a mirror, or train a sub-agent. Owner decryption is explicit, scoped, and authenticated.
- Fail closed at **trade submission/broadcast gates**, not into blindness. On external drop/jam/lane failure, refuse trade and continue observation, stance diagnosis, refusal recording, and historical reads. A local ledger durability/commit failure also blocks trading.
- Interpret **two-way glass** as owner↔agent transparency of causes, equations, refusals, and paths—not permission to bypass security gates, leak private keys, or remove explicit execution throttles silently. Mirror every gate and throttle decision to both views.
- Treat unkeyed hash chains as relative to a trusted checkpoint. Pair held-snapshot comparison and HSM/owner-signed checkpoints with asynchronous off-host append-only copies. Never require network to verify local checkpoints.
- Never sign with real keys, broadcast, move funds, or run live trading without explicit operator authorization for the exact target environment and parameters. Never read real owner keys from fixtures into prompts, logs, commits, or test artifacts.

## Compatibility

This package is custom. It runs with local or cloud models, in a terminal or in another dashboard. It is not tied to one editor or one model vendor. Frontmatter is only `name` and `description`.

It uses MCP v2, ordinary Python, Rust, and Zig tooling, and the 13-column claim ledger owned by `aceverifyskill` §4. The historical MCP server reads local state only. Evidence is prose plus executable oracles. No provider-specific prompt wrapper, tool-calling annotation, or model pin is in this package.

Do not describe the selftest as Python-stdlib-only. `scripts/ledger_core.py` imports `cryptography` for AEAD. MCP client checks are skipped when `mcp` is not importable. When `zig` is absent, `CoreTests.setUpClass` skips the entire class, including the pure Python oracles, and the process can still exit 0 after `Ran 0 tests`. That exit does not prove those oracles.

Fee, order-lifecycle, and generic crypto recipes stay in `aceverifyskill` §7. Do not copy them into this package. Cite that section.

## Start in the live repository

1. Load and follow `aceverifyskill` if available. Preserve its evidence protocol, language contract, HSM/signing constraints, and PR device-auth flow. Do not conflate the **runtime record ledger** with the **verification claim ledger**.
2. Inspect the existing checkout before editing: `git status --short --branch`, `git log -n 5 --oneline`, repo instruction files, workspace `Cargo.toml`, `policy/`, `.verification/`, `bins/skye`, `bins/integrity`, `zig/`, `ports/journal`, `adapters/rpc`, and resident loop code. Never overwrite user or unrelated changes.
3. Baseline: see the ## Baseline section of `.verification/record-domain-ledger.md`. Re-verify any version-specific fact against the current checkout before editing. The public tree keeps the Rust workspace under `skye-arr-main/`, with `skye`, `ray`, and `skyeray` bins plus `codebase-watchdog`, and `.verification/cli-ledger.md` already has open HSM/Landlock `UNVERIFIED` rows. Preserve those open rows and link children. Do not copy a checkout SHA into this file.
4. Create `.verification/record-domain-ledger.md` from `assets/claim-ledger-template.md` (or extend the repo's matching claim-ledger convention without changing its exact columns). Put unverified properties in `UNVERIFIED` rows immediately; fill artifact SHA-256 values only from real completed runs.

## Read references on demand (progressive disclosure)

Read each file directly from this skill directory only when the task branch requires it:

- **Schemas, commit order, fishtank mirrors, continuous memos, show-work equations, tokenization logic, and RL cohorts:** [references/architecture.md](references/architecture.md). Read for RecordSnapshot fields, bi-temporal model, private-envelope binding, two-way glass rendering, flash-lane capability tokens, SPL Token-2022 semantics, and unbiased self-study.
- **ZFS snapshots, holds, EBUSY, bookmarks, raw streams, SHA-256 manifests, no-pruning capacity, and delegated permissions:** [references/zfs-permanence.md](references/zfs-permanence.md). Read before touching `zfs` commands or writing durability claims.
- **MCP v2 API behavior, exact tool/resource contract, owner token security, strict English grammar, and Zig C ABI/ctypes integration:** [references/mcp-and-zig.md](references/mcp-and-zig.md). Read before implementing the server or Zig boundary.
- **Health-scored RPC transport, four latency metrics, priority fee math/percentiles, avoiding clustered lanes, bounded same-bytes rebroadcast, and multi-bank slots:** [references/lanes-and-rpc.md](references/lanes-and-rpc.md). Read for real-time flightwatch, lane selection, Solana landing recipes, and stream reconciliation.
- **Central claim ledger, the 13 columns from `aceverifyskill` §4, five mandatory artefacts, red/green protocol, mutants, trace replay, SHA-256, Landlock, seccomp, strace, and seed claims/mutants:** [references/verification.md](references/verification.md). Read before formulating or reporting any correctness or safety claim. Do not restate `aceverifyskill` §7 recipes here.
- **Dated 2026-10-24 to 2026-12-23 research on semantic formalization, Charon/Aeneas/Lusterna Rust→Lean translation, multi-bank Solana slots, CallDiff, claim laundering, evidence retention/sufficiency, RL rollout steering, post-quantum signing, and IOSCO tokenization:** [references/research-2026-10-24-to-12-23.md](references/research-2026-10-24-to-12-23.md). Read when grounding design choices in recent published evidence; recheck moving feature gates and release status before applying.

## Core implementation workflow

### 1. Define RecordSnapshot and pure kernels

Use constrained canonical encoding (UTF-8 sorted keys, no floats/NaN, decimal strings for `u128`/large atomic amounts) with pinned Rust↔Python vectors. Store public queryable fields—timestamps, `tick_id`, chain `{chain_id, slot, bank_id, blockhash, commitment, confirmation_status}`, stance, public health/lag/drop/jam metrics, capacity, flow hashes/metadata, lane gate/refusals, equations, non-secret summary, and strategy score ppm—in clear.

Keep actual PnL, charged fees, trade details, receipts, and private narrative in one AES-256-GCM envelope-encrypted private object (`private_box`). Use a fresh random DEK and nonce per tick; wrap DEK with owner KEK; bind inner AEAD AAD to `{prev_hash, public}` so ciphertext cannot move to other equations or predecessor. Compute chain hash over the canonical body containing `private_box`. Never put raw KEKs or tokens in the dataset.

### 2. Commit before HEAD advances, and recover exact tails

Write a new tick file atomically (`O_EXCL`/atomic link, file `fsync`, directory `fsync`; never overwrite). Then ensure ZFS snapshot, exact hold tag `skye-record`, and bookmark exist and are verified. Only then atomically publish/fsync `HEAD.json`.

On startup, recover canonical orphan tail files in order: verify chain arithmetic, idempotently create any missing snapshot/hold/bookmark (or finish failed hold/bookmark for an existing snapshot), and advance HEAD sequentially without changing a single stored byte. If recovery fails, block live execution and keep diagnostics/historical reads running.

For real-time flows that occur after a tick boundary, append flow records referencing `tick_id` and include their commitment/root in a later snapshot/HEAD transition—do not mutate the earlier JSON. Require pre-broadcast authorization/intent records before seal/send where policy forbids unrecorded trades. Align with `ports/journal`'s rule that a dropped required journal record is a failure, not a silent send.

### 3. Bind ZFS permanence without unsafe shortcuts

- Default canonical backup for encrypted datasets: `zfs send -w -h` (raw encrypted stream plus holds) with SHA-256 of exported stream bytes bound into an authenticated manifest. Never pass `-U` (unencrypted fallback). Use `zfs send -i <snapshot|bookmark> <target>` deliberately (`-I` for all intermediates); `-i` bookmark source and raw send rules must match target history.
- Never combine raw and redacted send for canonical ledger backups. Redacted streams omit blocks by design.
- Distinguish ZFS block checksums (`checksum=sha256`) and send-stream checksums from a SHA-256 cryptographic manifest with authenticated origin. A bare sidecar SHA-256 detects corruption, not attacker modification of both stream and sidecar.
- Never use `zfs receive -F` or destructive receive on replicas. Prefer tested `receive:append` and minimal `zfs allow` delegations; verify on installed OpenZFS. Run local `zfs` commands via argument arrays (`shell=False`) and bounded timeouts.
- ZFS holds cause `zfs destroy` of a held snapshot to fail with `EBUSY`; they do not stop root from running `zfs release` or destroying pools. Use non-root service users, separate hold administration, off-host replicas, and real EBUSY/delegation tests on sacrificial scratch snapshots only.
- Treat "no pruning" as a hard rule for committed snapshots/history. Enforce disk reserve guards before space exhaustion; stop new trades in reserve-guard while keeping emergency append-only refusal/heartbeat capacity. Never delete held snapshots to solve capacity.

### 4. Extend the right Zig frame

In the inspected baseline, `zig/tx.zig` is RLP/shortvec transaction encoding; the resident tick frame is `zig/messaging.zig` (`skye_tick_encode/decode`, 4-byte little-endian length). Do not put Record Domain framing into RLP code by mistake.

Use `assets/zig/record.zig` (copy into `skye-arr-main/zig/record.zig` when implementing in repo, add `_ = @import("record.zig");` to `zig/lib.zig`):

- `skye_record_chain_hash` computes domain-separated SHA-256 over previous hash, little-endian `u64` tick, and canonical payload.
- `skye_record_frame_encode` extends the existing 4-byte LE tick-frame convention with an inner `tick_id_le_u64 || payload`, returning `0` on max-length or capacity failure and allocating nothing. Caller supplies buffers and capacity; functions retain no pointers and are thread-safe/stateless.

Keep existing `zig/build.zig` static `skye_zig` linkage for Rust via the dedicated `zig/ffi` crate (the only boundary allowed `unsafe`, with length checks). For Python `ctypes`, build a separate dynamic library with `-OReleaseSafe` (`zig build-lib -dynamic ...`) and load with `scripts/zig_hotpath.py` (`argtypes`/`restype` explicitly declared). Prove C ABI parity with `hashlib`/reference vectors and native bounds/mutants; Miri does not execute Zig FFI machine code.

### 5. Expose the exact MCP v2 surface

Use `mcp[cli]` v2 and `from mcp.server import MCPServer`. The bundled `scripts/mcp_server.py` implements the exact operator-owned contract—do not rename, add write/sign/broadcast tools, or redesign it away during interface brainstorming:

```python
from mcp.server import MCPServer

mcp = MCPServer("skyeray-record")

@mcp.tool()
def query_snapshot(question: str, tick_range: tuple[int, int] | None = None) -> str:
    """Translate a plain-English question into a structured ledger query and return matching tick ids."""

@mcp.tool()
def get_decision(tick_id: int) -> dict:
    """Return the raw equations and the owner-English summary for one tick."""

@mcp.tool()
def verify_chain(start: int, end: int) -> bool:
    """Walk the hash chain and ZFS holds for the range; return False on any break."""

@mcp.tool()
def request_owner_decrypt(tick_id: int, owner_token: str) -> dict:
    """Decrypt PnL/fees/receipts only for an authenticated owner. No auto-decrypt."""
```

Resources:

- `ledger://snapshot/{tick_id}` — exact stored raw JSON entry object (serialized canonical content, including `private_box` ciphertext and `entry_hash`, never augmented or decrypted).
- `mirror://owner/{tick_id}` — owner English + Mermaid/visual blocks and equations, with private economics `LOCKED` because this URI carries no credential. Client-side explicit owner decrypt may render unlocked values in memory for that response only.
- `mirror://agent/{tick_id}` — equations, variable/unit bindings, raw public metrics, lane health, flows, and capacity.

Behavioral rules:

- `query_snapshot` compiles known English into a strict allowlisted `QueryAST`, intersects optional inclusive `tick_range`, and returns a JSON string containing `tick_ids` plus `query_ast`—never prose alone. Reject unknown trailing tokens and invalid clauses; never execute a valid prefix while dropping malformed siblings (whole-turn/total recognition).
- Never auto-decrypt to make encrypted PnL/charged-fee fields searchable. Reject such clauses with a typed `encrypted_field_query` error and guide the owner to narrow on public fields, then explicitly decrypt selected ticks. Planned fee caps or fee estimates are non-private only when labeled as estimates, not actual fees.
- `verify_chain` returns `False` on missing tick, non-canonical bytes, predecessor/hash mismatch, missing snapshot, missing exact hold tag, or subprocess failure. Pair local held-snapshot/checkpoint comparison for trusted-tip anchoring; keep historical calls network-free.
- Historical methods never invoke external RPC. Real-time RPC flows come from producer records and carry endpoint alias, method, latency, response slot/bank/blockhash, status (`ok`, `timeout`, `drop`, `jam`, `429`, `parse-error`, `refused`), and request/response hashes with credentials stripped.
- Use stdio by default (`mcp.run()` / `SKYERAY_MCP_TRANSPORT=stdio`). Never print logs to stdout on stdio. For Streamable HTTP, bind loopback unless behind authenticated TLS/OAuth and enforce per-tool RBAC so non-owner agents cannot invoke decrypt even though the tool is listed. In MCP SDK v2.4.1, bare `-> dict` tools were measured returning JSON in `content[0].text` with `structured_content=None`; clients should parse text unless return types are concrete Pydantic models. `-> bool` returned `structured_content={'result': ...}`.
- Modern MCP protocol versions do not support server-initiated elicitation callbacks on that path (`NoBackChannelError`); do not rely on interactive password prompts inside the tool. Treat `owner_token` arguments as sensitive (host/log visibility) and prefer short-lived, tick-scoped opaque tokens supplied by an owner broker to an owner-authorized client, never model-invented bearer secrets or URLs.

### 6. Enforce lane-local fail-closed flightwatch and bounded landing

Connect real-time RPC through the existing health-scored selector/transport at the revision named in the ledger Baseline. Do not assume `adapters/rpc/src/rpc_selector.rs` is called by `skye` (its module comment says it is not). Never cross chain, transport kind, or purpose limits; preserve cooldown and token-bucket controls.

Track separately per endpoint/method: RPC call p50/p95/p99 from mergeable histogram buckets, data freshness slot lag (`tip_slot - observed_slot` plus stream age), submission acknowledgment latency, and time-to-land in slots plus landing and revert rates. Record `drop_count`, `jam_count`, 429s, heartbeat/stream sequence gaps, and integer `score_ppm` with hard freshness/continuity bounds that outrank weighted averages.

For a jammed/dropping/clusters-congested lane: set lane state `STALE`, `DROP_SUSPECT`, `JAMMED`, or `QUARANTINED`, set `gate_pass=false` with specific `refusal_codes`, and block trade submission. Simultaneously continue collecting from surviving observation lanes, append refusals/flows to the local ledger, update stance (`defensive`/`halted-new-risk`), and update owner and agent mirrors with why and suggested alternate paths. Never interpret "two-way glass, no barriers" as blind trade execution or unrecorded retries.

Compute Solana priority fees in integer units: `priority_fee_lamports = ceil_div(cu_price_micro * cu_limit_units, 1_000_000)` plus base signature fee and bounded tip. `getRecentPrioritizationFees` uses micro-lamports/CU, a cache of up to 150 blocks and up to 128 writable accounts (verify target endpoint). Pass writable pool/reserve accounts, not program IDs; document whether percentile uses nonzero subset and nearest-rank rule, and clamp with checked integers to explicit `max_cu_price_micro` and total-fee caps. Avoid failure-domain-correlated endpoints and clustered writable-account contention.

Rebroadcast only identical signed bytes within blockhash validity, attempt, and lane-health bounds. Record `tx_sha256` and signature. Any changed fee/instruction/blockhash creates new bytes and a new child intent requiring fresh authorization. RPC send acknowledgment is not landing, and simulation is not inclusion proof.

### 7. Verify with the central claim ledger before any completion statement

The claim ledger is the central verification artifact. Use the 13 columns from `aceverifyskill` §4. Do not invent a second header.

```markdown
| Claim_id | Invariant (named state) | Harness | Authority (rev) | Rung / tool | Command | Artifact (path + sha256) | Bound / coverage | Trace conformance | Does not prove | Child / disposition | Status | Extension |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
```

`Extension` is `-` on Record Domain rows unless a later module sets `ext:<module>:<token>`. The checker is shared. Do not fork it.

Statuses: `VERIFIED`, `MODEL_CHECKED`, `MODEL_ONLY`, `TESTED`, `MUTATION_ONLY`, `SPEC_SHALLOW`, `UNVERIFIED`, `ESTIMATE`. Follow `references/verification.md` for all five mandatory artefacts per safety property and the seed invariants/mutants (`REC-001` through `REC-013`).

Execute in order:

1. Write named-state invariant, falsifier ("This claim is false if…"), authority revision/date, and API-usage harness covering legal call order. Use independent oracles; never grade your own bug solely with your own prompt.
2. Run **RED** against pre-fix/buggy behavior. Save raw log, nonzero exit code caused by target assertion (not import/path/setup error), and SHA-256.
3. Implement the minimal complete fix; run identical command **GREEN** (exit 0). Record tool versions, bounds, case counts, flags, and provenance (`MEASURED`, `DERIVED`, `ESTIMATE`) for every number.
4. Run registered mutants and require target test failure. Use `cargo mutants` for Rust (`--package`, `--file`, or `--in-diff` with recorded version), plus explicit safe source-mutation scripts for Python and Zig. Restore exact source and verify hash after each mutant. Triage equivalent survivors. Never run an unsafe out-of-bounds mutant that can corrupt the Python parent process—use boundary off-by-one mutants.
5. Replay recorded traces through model and implementation and assert identical transitions/refusal reasons. Without replay label models `MODEL_ONLY`. Hash completed logs/reports/SARIF after producer exit (`sha256sum`) and record paths+digests.
6. Test no-network with both runtime socket denial and `strace -f -e trace=network` (with a negative control that adds a dial and makes the trace parser fail). Verify Landlock via ABI probe and canaries, not kernel version strings; pair with seccomp because Landlock does not mediate network sockets. Keep raw KEKs and `/dev/zfs` admin ioctls out of an LLM-adjacent process—use local Unix-socket least-privilege helpers if needed.
7. Validate the register with `python <SKILL_DIR>/scripts/check_claim_ledger.py <ledger.md>`. Every meaningful `Does not prove` item links `child:<Claim_id>` (or exact `scope-limit(out-of-scope-by-design)` plus recorded `operator-acceptance:` evidence). A parent cannot reach `TESTED` or higher until every linked child is at least `TESTED`. After child fixes, rerun parent mutants; regressions keep the gap open.

Run bundled checks through an interpreter (never rely on executable bits on FUSE):

```bash
# Locate SKILL_DIR as the directory containing this SKILL.md.
python <SKILL_DIR>/scripts/selftest.py --zig <path-to-zig>
python <SKILL_DIR>/scripts/selftest.py --zig <path-to-zig> --mutants
# With mcp[cli]>=2 installed on PYTHONPATH, selftest also exercises Client(create_server(...)) in memory.
```

The bundled tests cover canonical chain/tamper checks, injected tail-crash recovery, exact raw resource identity, strict AST queries, locked views, scoped owner decrypt, socket-denied historical paths, Zig ctypes differential vectors/capacity, claim-ledger schema/child rules, MCP v2 in-memory tools/resources, and 5 targeted mutants. Passing these bundled tests proves only their stated local reference scope—it does not prove production ZFS EBUSY/delegation, real power-loss durability, kernel Landlock/ strace traces, HSM custody, or live RPC landing. Label unrun host checks `UNVERIFIED[not-run:tool-unavailable]` or `UNVERIFIED[not-run:...]` and keep closing them on capable target machines.

## Deliver and report honestly

Before claiming "it works" or finishing, output the populated claim ledger (or its exact repo path plus all relevant rows and raw command summary), red/green and mutant commands/exits/hashes, and remaining `UNVERIFIED` items with their `does not prove` and child dispositions. Never use forbidden confidence words (`should`, `likely`, `probably`, `looks correct`, `I believe`, `confident`, `seems to work`, `that should be fine`) as substitutes for evidence; tag unsupported claims `UNVERIFIED[...]`.

Where `aceverifyskill` §10 says a missing child claim is a session-stop, this module specifies: halt promotion of that branch, report session state `WORKING`, and continue all non-blocked in-scope work. `DONE` is not a valid answer to an open child. The checker stays the one in `scripts/check_claim_ledger.py`. Do not fork it. Open a GitHub pull request only when explicitly requested, using the device-authentication steps in `aceverifyskill` §13, on a clean scope-reviewed branch.
