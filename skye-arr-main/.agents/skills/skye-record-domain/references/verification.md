# Evidence-first verification for Record Domain

## Contents

- [Two ledgers, never conflated](#two-ledgers-never-conflated)
- [Five mandatory artefacts and exact columns](#five-mandatory-artefacts-and-exact-columns)
- [Red/green, mutation, trace, and hashing protocol](#redgreen-mutation-trace-and-hashing-protocol)
- [Gap closure, child claims, and session state](#gap-closure-child-claims-and-session-state)
- [Record Domain seed claims and mutants](#record-domain-seed-claims-and-mutants)
- [Rust, Zig, crypto, ZFS, and MCP test rungs](#rust-zig-crypto-zfs-and-mcp-test-rungs)
- [Landlock, seccomp, and strace](#landlock-seccomp-and-strace)
- [Evidence language and provenance](#evidence-language-and-provenance)

## Two ledgers, never conflated

- **Runtime record ledger:** append-only `RecordSnapshot` entries, flows, ZFS snapshots/holds/bookmarks, ciphertext commitments, and hash chain. It is the system's data memory.
- **Verification claim ledger:** the central engineering evidence artifact recording which safety claims are proven/tested, by which harness/oracle, with what falsifier, mutant, trace, artifact SHA-256, limits, child claims, and status. Store it under the repository's existing convention (`.verification/record-domain-ledger.md` fits the existing `.verification/cli-ledger.md` layout).

Update `.verification/cli-ledger.md` only for its own claims and link cross-references; do not overwrite open HSM/Landlock `UNVERIFIED` rows. Before writing "it works" or "done," emit the Record Domain verification claim ledger.

## Five mandatory artefacts and exact columns

For every safety property, require all five (from `aceverifyskill` evidence protocol rev. 2026-12):

1. **Statement + API-usage harness:** invariant over named state plus executable harness enumerating legal API call sequences (LTL/state monitor for call order such as `auth_before_decrypt`, `commit_before_broadcast`, `no_decrypt_in_query`). A fuzz harness for one sequence is `SPEC_SHALLOW`, not an API spec.
2. **Executable test:** property, boundary, vector, bounded model check, or proof that fails when statement is false.
3. **Registered mutant:** minimal source change that turns the oracle red; equivalent survivors triaged with reasoning. If no mutant is killed, test is decorative or mutant registration is wrong.
4. **Trace conformance:** replay recorded production/simulation execution traces through model/spec and implementation and assert identical transitions; otherwise label model work `MODEL_ONLY`.
5. **Register row:** exact claim-ledger columns below, with explicit non-proof limits.

Use the 13-column header from `aceverifyskill` §4. Do not rename columns or split gaps into a second table. `Extension` is `-` unless a module sets `ext:<module>:<token>`.

```markdown
| Claim_id | Invariant (named state) | Harness | Authority (rev) | Rung / tool | Command | Artifact (path + sha256) | Bound / coverage | Trace conformance | Does not prove | Child / disposition | Status | Extension |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
```

`Status` must be one of: `VERIFIED`, `MODEL_CHECKED`, `MODEL_ONLY`, `TESTED`, `MUTATION_ONLY`, `SPEC_SHALLOW`, `UNVERIFIED`, `ESTIMATE`.

Validate structure, real SHA-256 format, child links, and child-before-parent promotion with:

```bash
python scripts/check_claim_ledger.py .verification/record-domain-ledger.md
```

The checker intentionally rejects template placeholders. Replace every placeholder only with a real file hash from that run. The checker cannot judge whether a command's printed evidence is honest—review raw logs and exit codes independently.

## Red/green, mutation, trace, and hashing protocol

Follow this exact loop for each claim:

1. **Name falsifier and authority.** Write `Invariant: ...` over named fields and `This claim is false if ...`. Cite primary authority with revision/date/commit: OpenZFS man page/version, Solana RPC docs date, Agave/Yellowstone commit, MCP SDK tag/commit, NIST FIPS 197 SP 800-38D for AES-GCM (verify exact publication identifiers before quoting), RFC 5869/8452 only if used, or repo policy commit. No authority -> `UNVERIFIED[no-authority]`.
2. **Independent oracle.** Define expected result from an authoritative vector, reference implementation, independently written model, or human-reviewed invariant. The same agent's prompt cannot be the sole author and grader of its own bug oracle. Keep pure kernels independent of RPC/clock/filesystem effects.
3. **RED run.** Run the test against pre-fix or deliberately broken target behavior and capture raw stdout/stderr and exit code. A valid RED fails for the target assertion/property (nonzero test exit with named failed test), not because an import failed, path was misspelled, compiler crashed for unrelated reasons, or file was missing. Save log before editing.
4. **GREEN run.** Apply the smallest complete implementation and run the identical command and test set. Capture exit 0, test count/case count/bounds, tool versions, compiler flags, and commit/diff hash. Rerun boundary negative controls (`cap-1/cap/cap+1`, exact `==` threshold, expired token one second past `exp`, wrong chain, wrong key id).
5. **Mutation run.** Inject one small semantic fault at a time. Require the relevant test to fail for the expected reason. Restore exact original source after each mutant and verify `sha256sum` of source equals pre-mutant digest (or clean `git diff --exit-code` on the touched file relative to the known baseline). Record mutant location, exact diff, test command, exit code, and kill log SHA-256. Triage survivors explicitly; never delete a failing test to kill a mutant.
6. **Trace conformance.** Record real/replayed tick input, API calls, flow events, and gate outputs with redaction of secrets only (hash/sequence metadata preserved). Replay traces through the executable specification/model and implementation; assert same ordered transitions and refusal reasons. Record the actual replay command/tool; do not imply SMT or theorem proving occurred.
7. **Hash evidence after run closes.** Hash log, JSON report, SARIF/JUnit, mutant manifests, and trace files after the producing process has exited (`sha256sum ... > manifest.sha256`). Hashing a live log and then appending invalidates the evidence link. Record artifact relative path plus lowercase 64-hex digest in the row.
8. **Close children and rerun parent mutants.** Every meaningful `Does not prove` gap links child claim(s). Child reaches at least `TESTED` (`TESTED`, `MODEL_CHECKED`, or `VERIFIED` as appropriate to its scope) before parent promotion. Rerun parent mutants after the child fix; if any previously killed mutant survives, treat as regression and revert parent to unpromoted status until repaired and re-killed.

Provenance tags for every numeric value: `MEASURED` (tool output on stated environment), `DERIVED` (explicit formula + named input values), or `ESTIMATE` (not run on target reality / external projection). Throughput, 18k TPS prototype claims, landing rates, actual venue fees, and MEV/fill outcomes are external reality—offline unit tests cannot prove them.

## Gap closure, child claims, and session state

- Every `does not prove` entry must be classified. If in scope, create a scope-limited or regression child claim ID and put `child:<Claim_id>` in `Child / disposition` of the parent and back-reference parent in the child row.
- A child must reach `TESTED` before a parent moves to `TESTED` (and a parent cannot be `VERIFIED` while any in-scope child remains `UNVERIFIED`).
- `scope-limit(out-of-scope-by-design)` is accepted only when `Child / disposition` also includes recorded operator acceptance: quote/date/reference token `operator-acceptance:<exact quote or dated decision reference>`. Operator saying "I pre-authorised everything" earlier for live HSM trading is **not** generic acceptance of an unrelated Record Domain test gap—keep acceptance scoped to the exact limit.
- Where `aceverifyskill` §10 says a missing child claim is a session-stop, this module specifies: halt promotion of that branch, report session state `WORKING`, and continue all non-blocked in-scope work. `DONE` is not a valid answer to an open child.
- If an in-scope gap has no child claim or cannot be closed due to missing tool, kernel, or authority, halt promotion of that branch: emit `UNVERIFIED[reason=...]` with the exact missing child and the required operator action. Do not mark the branch `DONE`. Continue all other non-blocked in-scope work. Fee, order-lifecycle, and generic crypto recipes stay in `aceverifyskill` §7. Do not paste them into this file.
- Distinguish evidence stop (claim cannot be promoted because evidence would overclaim) from work abandonment (leaving implementable child work undone). Evidence stop never authorizes abandoning unblocked implementation.

## Record Domain seed claims and mutants

Instantiate these in the repository ledger with real artifact hashes and harness paths:

| Claim_id | Named-state invariant / falsifier | Registered mutants (minimum) | Critical `Does not prove` child |
| --- | --- | --- | --- |
| `REC-001-chain-link` | For every adjacent stored tick in `[start,end]`, `entry[i].prev_hash == entry[i-1].entry_hash` and recomputed `entry_hash` equals stored hash; false if single-bit public/prev/ciphertext mutation passes `verify_chain` | ignore `prev_hash` comparison; skip `entry_hash` recompute; accept non-canonical file bytes | Does not prove ZFS snapshot exists or holds survive admin release -> child `REC-002-zfs-holds` |
| `REC-002-zfs-holds` | For every tick in range, configured ZFS snapshot exists and `zfs holds -H` reports exact `skye-record` tag; false if file chain passes while hold missing | skip hold check; substring tag match accepting `not-skye-record`; accept failed `zfs list` exit | Does not prove non-root caller lacks `zfs release/destroy` or off-host replica exists -> child `REC-002b-delegation` |
| `REC-003-historical-no-dial` | Running all 4 tools (non-network decrypt with local key) and 3 resources opens zero external network sockets/syscalls; false if one historical call dials | add `socket.create_connection`/`connect` inside `query_snapshot`; resolve remote URL in query | In-process monkeypatch does not prove native subprocess syscall silence -> child syscall `strace` + seccomp tests |
| `REC-004-no-auto-decrypt` | `query_snapshot`, `get_decision`, raw/owner/agent resources never call decryptor or emit private plaintext markers; false if sentinel private value appears or decryptor mock invoked | call decrypt in `get_decision`; merge private summary into `owner_mirror`; cache plaintext globally | Does not prove non-owner HTTP caller blocked from calling explicit decrypt tool -> child `REC-005b-tool-rbac` |
| `REC-005-owner-auth` | `request_owner_decrypt(t, token)` succeeds iff token hash constant-time matches active unexpired grant with scope for `t` and `kid`; wrong token/tick/kid always denied | replace `hmac.compare_digest` branch with `if True`; remove scope check; ignore expiry | Local software keyring does not prove HSM non-extractability or zero Python memory copies -> child key-custody threat model |
| `REC-006-ciphertext-binding` | Moving valid `private_box` from tick A or different `public` equations fails AEAD authentication; fresh DEK/nonce per encryption | reuse nonce with same DEK; omit `prev_hash`/public digest from AAD; accept unauthenticated fallback plaintext | Does not prove entropy source quality or side-channel resistance -> native crypto review/vector claim |
| `REC-007-per-tick-atomic` | Published `HEAD.json` references only fsynced canonical entry with matching ZFS snapshot+hold; crash at every fault-injection point leaves recoverable exact tail and no overwritten prior file | advance HEAD before snapshot; overwrite existing tick path; skip directory fsync | Tests without ZFS/power-loss harness do not prove power-failure durability on target pool -> hardware/fault VM child |
| `REC-008-lane-gate` | `lane_safety.gate_pass == true` implies all hard health/fee/capacity/commit predicates hold; no broadcast flow on failed gate (`broadcast => gate_pass`); false if injected stale/lag/drop/jam tick emits send | delete slot-lag gate; `<=` -> `<`; ignore `record_domain.last_commit_verified` | Offline model does not prove real-time network cannot drop post-gate packets -> live observation labeled external reality |
| `REC-009-observe-on-refusal` | When lane gate refuses external jam/drop, diagnostic flows and append-only refusal records still grow and historical reads succeed; false if process exits, spool drops refusal, or local writes halt | `return` early before recording refusal; exit process on lane failure; block historical read on lane cooldown | Diagnostic observation from surviving sources does not prove global chain liveness -> label coverage bound |
| `REC-010-same-bytes-bounded` | Every rebroadcast attempt in intent group has identical `tx_sha256`, signature, valid blockhash window, and `attempt <= max_attempts`; false if retry loop mutates fee bytes without new child intent or exceeds attempts | rebuild transaction inside retry; unbounded `while True`; drop `last_valid` check | Does not prove leader will land rebroadcast; label landing rate `ESTIMATE`/`MEASURED` from live sample |
| `REC-011-bank-identity` | Candidate flows key on `(slot, bank_id, source)` locally and reconcile cross-provider on `blockhash`; never merge two bank branches by slot alone; historical cutoff never sees later `Confirmed` transition | group streams by `slot`; drop abandoned observation rows; allow `recorded_wall_ms > cutoff` in features | Replay conformance on recorded traces does not prove behavior on unobserved client release -> pin Agave/Yellowstone versions child |
| `REC-012-zig-c-abi` | For all tested boundary inputs, hash equals Python/known SHA-256 reference, frame prefix and `tick_id_le` match layout, insufficient capacity returns 0 without output mutation beyond buffer | `<` -> `<=` cap guard; big-endian length mutation; omit domain prefix from hash; off-by-one inner length | Native differential tests do not prove absence of UB under all callers or zero heap allocation -> allocator-interposer/ASan + code audit child |
| `REC-013-rl-cohort` | Fixed public seed + committed window deterministically fixes cohort manifest before labels/rewards; all sampled group hashes replay identically; false if worker-chosen subset changes admitted manifest | draw after reading reward; accept worker-supplied group IDs without checking rule; allow post-cutoff features | Offline selection determinism does not prove reward function measures trading quality -> human/economic review claim |

## Rust, Zig, crypto, ZFS, and MCP test rungs

Select the cheapest rung that actually discharges the claim (codes follow `aceverifyskill`):

- **E9 authoritative vectors / E1 differential:** AES-GCM known-answer vectors and official/venue encodings; Zig `skye_sha256` and `record` hash vs `sha2` Rust crate and Python `hashlib` on pinned vectors; Solana shortvec/RLP existing vectors. Pin commit/revision. Use `cryptography` library AEAD, never hand-rolled AES.
- **E7 proptest + E3 Kani (bounded overflow/no-panic):** fee conversion `ceil_div`, rational score ppm, capacity free-byte comparisons, bounded frame lengths. Record `unwind` and loop bound for Kani (`cargo kani --harness ...`). `u128` wrap checks; Kani proves only within unwind/instrumentation bounds.
- **E8 `cargo-mutants`:** for Rust crates, e.g. `cargo mutants --package <crate> --file src/record.rs` or `--in-diff <diff>` pinned to installed version. Inspect `mutants.out` caught/missed/unviable and triage equivalent survivors. Run from repository root with timeout budget recorded. Python and Zig are not mutated by `cargo-mutants`: use explicit source-replacement fault scripts (bundled `selftest.py --mutants` demonstrates 5 safe mutants) and call them **manual source-mutation evidence**, not `cargo-mutants` output. For a formal Rust safety promotion, run `cargo-mutants` on the Rust wrappers too.
- **E10 Miri + unsafe boundary:** run Miri on pure Rust and FFI wrapper logic with mocked extern functions where supported; state explicitly that Miri does not execute the Zig shared library's machine code. Use ASan/UBSan or allocator-interposer C/Rust harness around compiled Zig for buffer-boundary tests and zero-allocation interposition checks (`malloc`/`calloc`/`realloc`/`free` fail test if called inside exported function). This directly tests "zero allocation" better than source inspection alone.
- **E5 TLA+/Quint/P + trace replay:** state machine `Observed -> AppendedLocal -> Snapshotted -> Held -> HeadPublished -> GateEligible` and lane `Healthy -> Degraded -> DropSuspect/Jammed -> Resynced`. Invariants `HeadPublished => ZfsHoldVerified`, `Broadcast => GatePass`, `AtMostOneHeadAdvancePerTick`, and lane drop preserves `ObserveContinues`. Until model traces are replayed against Rust/Python transitions, label `MODEL_ONLY`, never `MODEL_CHECKED` code equivalence.
- **E2/E4 Lean / Rust proofs (optional high rung):** for pure fee/share/token conservation or query AST semantics, Charon/Aeneas + Lean (Lusterna-style) or Verus/Kani can prove translated/model code. Record Charon/Aeneas and Lean toolchain commits, source rewrites, `#print axioms`/`collectAxioms` output (no `sorryAx`, no agent-added axioms), and trust assumptions. Re-test translated model against Rust traces—kernel checking proves theorem about model, not translation fidelity.

### Lusterna-specific lessons for computational translation

Certora's Dec. 10, 2026 Lusterna release is a concrete implementation reference, not magic:

- Four stages separate Infer, Translate (Charon + Aeneas to pure Lean 4), Formalize (theorem construction with non-triviality/adversarial checks), and Prove. Deterministic harness—not an agent—assigns verdict.
- Verdicts distinguish `Proven`, `Refuted` (agent-found counterexample still needing reviewer/kernel-independent confirmation), `Unprovable` (extraction limitation), and `Open` (unresolved). Map these cleanly to your ledger (`VERIFIED`, counterexample/`TESTED` bug reproduction, `UNVERIFIED[tool-cannot-model]`, `UNVERIFIED[open]`); never flatten `Open` or `Unprovable` into failure of the property or proof of absence of bugs.
- Any Rust rewrite needed to make Aeneas translate it is a **trust assumption**: run property-based differential tests between original and rewritten Rust and record the diff in the claim row.
- Lusterna blocks hypotheses restricting the function inputs themselves—only surrounding context assumptions allowed. Adopt this rule to prevent "proving" `no_overpay` by assuming `amount <= budget` inside the theorem without verifying the caller gate.
- Record Lean toolchain/kernel commit. The Lean kernel is a small trusted base, not metaphysical infallibility; run pinned toolchain CI, `#print axioms` on final theorem objects, and independent rebuilds. The Certora Dec. 17 guide explicitly discusses kernel/runtime bugs and statement-fidelity risk.

### Tokenized vault/share invariants inspired by ToyVault

When encoding tokenization or strategy-share logic, include stateful sequence properties—not per-function isolated tests:

- Solvency and conservation: with integer atomic units and defined rounding, `total_claims_value <= vault_assets_value` under explicit definition (naive `shares <= assets` ignores decimals/asset unit mismatch! Compare values in common asset atomic unit or track share/asset exchange ratio separately; copy Lusterna's English wording only after translating to typed dimensional units).
- Liveness after rewards/slashes: `rewards_added_before_first_deposit` can create `assets > 0, shares == 0`, causing naive `shares_to_issue = deposit * 0 / assets == 0` and blocking later deposits (or issuing free ownership). Define first-deposit minimum liquidity, virtual shares offset, or donation-handling rule and model-check call sequences `Initialize -> AdminReward -> Deposit`, plus `Initialize -> Slash -> Deposit -> Withdraw`.
- Never allow `shares_issued == 0` for positive deposit unless policy explicitly defines dust handling and records refund; state rounding direction (shares minted rounds down in favor of vault; assets redeemed rounds down/according to documented fee policy) and test zero-share dust boundaries.

## Landlock, seccomp, and strace

Align with `skye-arr-main/policy/confinement.md` and current `adapter-integrity` implementation—reinspect at working commit:

- Probe actual Landlock ABI with `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESETS_VERSION)`. If ABI is below required version (`ENOSYS` kernel unsupported or `EOPNOTSUPP` disabled), report exact exit codes matching repo policy (repo documents `3` for ENOSYS, `4` for ABI/EOPNOTSUPP, `5` for canary/thread/filter mismatch, `6` for wrong kernel lane). A kernel release string or README claim is not proof Landlock enforcement exists.
- Existing policy notes: one thread until `restrict_self` for its ruleset; `openat2` with `RESOLVE_NO_SYMLINKS` for rule paths; pre-open alert log `O_APPEND|O_CLOEXEC|O_NOFOLLOW|O_DSYNC` before confinement and verify append size growth; Landlock does **not** mediate `fcntl`, `ptrace`, or network sockets—repo compensating controls use seccomp for `connect` and UDP sockets and other denials. Do not claim Landlock alone enforces "no network dial."
- Filesystem-only Landlock rule sets must be scoped to read paths for the ledger dataset/snapshots and the minimum runtime libraries/interpreter if not preloaded. Deny write access to `entries/`, `HEAD.json`, and the owner keyring for historical read workers. Owner decrypt and query should be separate OS processes or drop privileges; never let a compromised query worker read raw KEK files directly. Design decrypt behind a local owner-key broker that exposes a narrow `unwrap_for_tick(tick_id, capability)` operation, not raw KEK filesystem access to Python.
- **Do not grant an LLM-adjacent Python MCP process unrestricted read-write `/dev/zfs` or `CAP_SYS_ADMIN`.** Raw ZFS ioctls can perform destructive pool operations regardless of ZFS path permissions. Preferred design: MCP queries a local, least-privilege, non-network Unix-domain helper whose only operation is `verify_holds(dataset, tick_ids)` returning structured results; Landlock allows only `AF_UNIX` connect to that specific socket (abstract Unix sockets outside domain can be blocked by repo `AbstractUnixSocket` rule—use an explicit filesystem socket path allowed in Landlock and keep domain rule consistent). For simpler local setups running `/usr/sbin/zfs holds`, execute as a non-root delegated user with OS permissions on `/dev/zfs` restricted by group and seccomp/ioctl policy, and record residual ioctl trust boundary honestly.

For syscall evidence on a Linux host with `strace`:

```bash
# stdio server driven by an automated MCP client script over stdin/stdout:
strace -f -qq -e trace=network -o .verification/artifacts/record-mcp.strace \
  python scripts/run_client_against_local_mcp.py > .verification/artifacts/record-client.out 2>&1
# Inspect trace with script: fail on socket(AF_INET|AF_INET6,...), connect(... AF_INET...), sendto external etc.
# AF_UNIX to an approved local helper is permitted only if policy explicitly lists its path; assert path allowlist.
sha256sum .verification/artifacts/record-mcp.strace .verification/artifacts/record-client.out
```

Note `strace -e trace=network` output formatting for `connect` includes `AF_INET` vs `AF_UNIX`; write an automated parser rather than eyeballing. Also run negative control with a deliberately added TCP `connect` and confirm parser fails and trace contains the dial. Strace ptrace interactions with Landlock/seccomp and user namespaces can change behavior—run both unconfined trace evidence and confined canary tests, and state what each establishes. If strace or ZFS is absent in your build environment, mark that claim `UNVERIFIED[not-run:tool-unavailable]`; never substitute passing Python unit tests for syscall/ZFS proof.

## Evidence language and provenance

Forbidden as substitute for evidence without an `UNVERIFIED` tag (from `aceverifyskill`): `should`, `likely`, `probably`, `looks correct`, `I believe`, `confident`, `seems to work`, `that should be fine`.

Use claim forms from the protocol:

- `VERIFIED[...]` only with required proof artifacts and kernel/prover output.
- `MODEL_CHECKED[E5:...; invariant=...; states=...; conformance=trace_replay_command]` (omit conformance claim if not replayed: use `MODEL_ONLY`).
- `TESTED[E9:vectors=...; commit=...]` or bounded harness exact bounds.
- `PROPERTY[E7:proptest:...; cases=N]` — N cases is statistical witness, not "all inputs."
- `MUTATION[E8:cargo-mutants; mutant=...; killed=true; survivors_triaged=N]` only for real cargo-mutants runs; use explicit `MUTATION[manual-source:...]` for Python/Zig mutation scripts.
- `RUNTIME[E6:...]` for runtime monitor/canary evidence.
- `SPEC_SHALLOW[...]` for one-sequence fuzz harness or unconformant shallow model.
- `UNVERIFIED[no-authority|tool-cannot-model|not-run|tool-unavailable|missing-child]` for honest blockers.
- `ESTIMATE(unverified)[source=...; value=...]` for external/unmeasured numbers.

Every numeric report carries `(MEASURED|DERIVED|ESTIMATE)` and environment/bound.
