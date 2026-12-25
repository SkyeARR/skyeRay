---
name: aceverifyskill
description: >
  Evidence package for financial, cryptographic, protocol, and consensus-adjacent code.
  A claim is admitted only when an artifact would fail if the claim were false:
  a harness, a test vector, a bounded or deductive proof, a property test, or a killed mutation.
---

# Evidence-First Verification (rev 2026-12)

> A claim is admitted only when an artifact exists that would fail if the claim were false. If no artifact exists, the claim is `UNVERIFIED` — say so.
>
> Corollary from 2026 verification practice: the oracle is the scarce artifact, not the proof. A proof about a shallow spec is a proof about the spec, not the code.

## Compatibility

This package is custom. It runs with local or cloud models, in a terminal or in another dashboard. It is not tied to one editor or one model vendor. Frontmatter is only `name` and `description`.

The evidence protocol is the ladder, the five artefacts, and the 13-column claim ledger in §4. No provider-specific prompt wrapper, tool-calling annotation, or model pin is part of this package. Tool version pins (Kani, cargo-mutants, OpenZFS, MCP, Agave) are authorities to re-check, not a choice of model. Figures in §6 are `ESTIMATE` until re-measured.

This package and `skye-record-domain` share one ledger schema. Do not keep a second table that drops `Child / disposition` or `Extension`. The runtime record ledger (ticks, ZFS, private boxes) is not this verification ledger. Domain recipes in §7 are not copied into other packages; those packages cite §7.

## 0. The five artefacts (mandatory for every safety property)

| # | Artefact | Rule |
| --- | --- | --- |
| 1 | Statement + harness | An expression over named state, plus an executable verification harness that models every legal usage of the API. A fuzz harness is not a spec; it models one call sequence. |
| 2 | Executable test | A test that fails if the statement is false: property test, boundary test, bounded proof, or symbolic check. |
| 3 | Registered mutant | A small source change the test must turn red. If no mutant can kill it, the test is decorative. |
| 4 | Trace conformance | Replay recorded execution traces through the spec/model and assert the same transition. A model that does not refine the code is a document. |
| 5 | Register row | Names the quantity, its producers, the test, the evidence class, and what it does not prove. |

### 0.6 Gap disposition (mandatory artefact)

A gap is a named `does-not-prove` entry that must be closed by a child claim (scope-limited or regression).

- An unclassified `Does not prove` entry is a failed row (§8).
- Every in-scope gap requires a child claim that is at least `TESTED` before the parent can move to `TESTED`.
- The child link lives in the `Child / disposition` column as `child:<Claim_id>`. Prose beside the table does not count.

## 1. Evidence ladder — pick the cheapest rung that can discharge the claim

| Rung | Tool / source | Establishes | Does NOT establish |
| --- | --- | --- | --- |
| E0 | Protocol spec, RFC/EIP/BIP, venue docs (dated revision) | The authority’s definition | That the code matches it |
| E0.5 | Verification harness, environment spec in LTL | A proof about the harness covers every well-behaved client | That the harness models every real client |
| E1 | Reference implementation / executable spec | Behaviour on the same inputs | Equivalence of your implementation |
| E2 | Verus, VerusBelt, Corten, Creusot, Prusti | For all inputs, given written invariants | That invariants match intent; a tool may not model async or closures |
| E3 | Kani 0.68 (bounded model check, contracts, stubbing) | All inputs up to the unwind bound; loop termination with `loop_decreases` | Loops or recursion beyond the bound |
| E4 | Z3/SMT; Certora Prover + CVLR; generated rules | Logical invariants over the program model | Reachability; a proposed property is not proof until the prover checks it |
| E5 | TLA+/TLC, Quint, P, Alloy, Loom | All behaviours of the model | That the model refines the code (needs trace conformance) |
| E6 | Runtime monitor / deterministic gate | Violations on the observed trace | Unobserved traces |
| E7 | proptest, cargo-fuzz | A statistical witness over N cases | Proof; a default N is not enough |
| E8 | cargo-mutants 27.x | The test suite catches injected faults | That the code is correct; some survivors are equivalent |
| E9 | `cargo test` against authoritative vectors | Exact conformance at a pinned revision | Behaviour outside the vectors |
| E10 | Miri, clippy, cargo-audit/deny/vet | UB, lint, or advisory findings on checked paths | Exhaustiveness over schedules or inputs |
| E11 | Human review | Judgment, intent, market context | Mechanical correctness |
| E12 | Inline assertions | Executable oracles inside the code | That each assertion can actually fail (pair with a checker) |

**Ordering note:** E0 is the source of truth, not evidence the code obeys it. E2, E3, and E5 are the rungs that can support “for all inputs” or “for all interleavings”. E7 and E9 support “for these inputs” only. E4 is proof only when the prover discharged the property.

Re-verify the calibration numbers and tool versions in §6 before treating them as authority. They are orientation.

## 2. Procedure (do this before writing a correctness sentence)

1. State the claim as an invariant over named state.
   - Bad: “the fee math is correct”.
   - Good: state the invariant explicitly.

     ```text
     round_trip_fee(book, size) == leg_fee(buy) + leg_fee(sell) + gas(buy) + gas(sell)
     ```

2. Build the harness. Enumerate every legal usage of the API. Rule out illegal call orders with LTL or an equivalent state monitor. Do not reuse a fuzz harness as the spec.
3. Locate the authority. Spec section, EIP/BIP number, vector ID, reference commit. Record the revision or date in `Authority (rev)`. If no authority exists, stop and mark `UNVERIFIED[no-authority]`.
4. Name a falsifier first. “This claim is false if…”. If you cannot name one, the claim is not testable. Rewrite it.
5. Pick the rung from §5. Use the cheapest rung that can discharge the claim.
6. Run it and capture raw output (command, exit code, tool version, bound, case count, SARIF or JSON artifact path).
7. Register a mutant for every invariant test. Triage equivalent survivors explicitly. Do not ignore them.
8. Replay a trace through the model or spec and assert conformance.
9. Write what the evidence does not establish. This section is mandatory.
10. When a `Does not prove` gap is in scope, add a child claim that closes it. The child must reach `TESTED` before the parent moves to `TESTED`.
11. After the child is `TESTED`, re-run the parent’s mutants. If a previously killed mutant survives, the fix regressed. The gap stays open.
12. A gap with no child claim is a session-stop for that branch only (§9 and §10). Halt promotion of the parent. Report session state `WORKING`. Continue every non-blocked in-scope item. `DONE` is not a valid answer to an open child. The only bypass is `scope-limit(out-of-scope-by-design)` plus `operator-acceptance:` in that same cell.

A checkout SHA for “the repo looked like this when this skill was written” does not belong in this file. Put it in the ledger `## Baseline` paragraph. Per-claim revisions stay in `Authority (rev)`.

## 3. Language contract

Forbidden without an `UNVERIFIED` tag:

`should`, `likely`, `probably`, `looks correct`, `I believe`, `confident`, `seems to work`, `that should be fine`.

Required claim forms:

```text
VERIFIED[E2:verus:fn=round_trip_fee]
VERIFIED[E3:kani:harness=proof_fee_no_overflow; unwind=6; bound=book_len<=8; sarif=…]
VERIFIED[E0.5:harness=api-usage; ltl=NoCallAfterClose; clients=all-well-behaved]
MODEL_CHECKED[E5:tla:Spec.tla; invariant=NoSubmitBeforeGatePass; states=1.2M]
MODEL_ONLY[E5:tla:Spec.tla; conformance=not-replayed]
TESTED[E9:bip32_vectors; vectors=1..5; commit=…]
PROPERTY[E7:proptest:inv_fee_monotone; cases=4096]
MUTATION[E8:cargo-mutants; mutant=fees.rs:141:>=->>; killed=true; survivors_triaged=2]
RUNTIME[E6:tick_monitor; invariant=no_broadcast_without_gate]
SPEC_SHALLOW[source=fuzz-harness; coverage=one-call-sequence]
UNVERIFIED[reason=no-authority | tool-cannot-model | not-run]
ESTIMATE(unverified)[source=venue-docs-2026-12; value=…]
```

Every numeric value in a report carries provenance: `MEASURED` (tool output), `DERIVED` (formula plus inputs), or `ESTIMATE` (not run).

## 4. Claim ledger (deliverable)

Produce this table before any “it works” statement. These 13 columns are the schema. `Child / disposition` holds child links. `Extension` is the only place a later module may hang a module-specific token without adding a 14th column. `check_claim_ledger.py` enforces this header and does not fork per module.

| Claim_id | Invariant (named state) | Harness | Authority (rev) | Rung / tool | Command | Artifact (path + sha256) | Bound / coverage | Trace conformance | Does not prove | Child / disposition | Status | Extension |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |

`Status` is one of `VERIFIED`, `MODEL_CHECKED`, `MODEL_ONLY`, `TESTED`, `MUTATION_ONLY`, `SPEC_SHALLOW`, `UNVERIFIED`, `ESTIMATE`.

`Extension` is `-` when the row has no module note. A module that needs its own field writes one token `ext:<module>:<token>` (lowercase module name, one token, no spaces, no pipes). The checker accepts the shape and does not interpret the token. Do not store a second status here. Do not add another column for the next module.

Validate, after real SHA-256 values replace placeholders:

```bash
python skye-arr-main/.agents/skills/skye-record-domain/scripts/check_claim_ledger.py .verification/<ledger>.md
```

Run that from the repository root. A placeholder hash is a failing ledger, not a verified one.

## 5. Rung selection

- “for all inputs”, pure or bounded: E3 Kani. Record `unwind`. The pin to re-check is Kani 0.68 until the ledger names a newer release.
- unsafe, UB, or raw pointers: E10 Miri and E3 Kani.
- unbounded loops with invariants: E2 Verus, VerusBelt, Creusot, or Prusti. Kani `loop_decreases` is for termination only.
- State machine or concurrent protocol: E5 TLA+, Quint, P, or Loom for atomics. Add an E0.5 harness and trace replay.
- Crypto or encoding conformance: E9 authoritative vectors and an E1 differential.
- arithmetic invariants over data: E7 proptest, an E8 mutant, and E3 for overflow.
- API-level library claim: an E0.5 verification harness. A fuzz harness alone is `SPEC_SHALLOW`.
- Smart contract or Solana program: E4 Certora Prover plus CVLR. A generated rule is not proof until the prover discharges it.
- External reality (fills, fees charged, latency): cannot be proven. Label `ESTIMATE` and measure live.

## 6. Calibration — what “good” looks like in 2026

> Every number in this section is `ESTIMATE` (paper-reported, not measured on this tree). Re-verify before relying on it. Do not copy a figure into a `VERIFIED` row.

Use these when judging whether an agent-produced proof or spec is credible:

- VeriContest (Oct 2026): best model’s first-attempt Verus proof rate is 13.95%; a Lean-backed verifier with agents proved 1,325/1,325 theorems, 70% on the first iteration, median about $1.17 per proof.
- VeruSAGE-Bench (Dec 2025): 849 system-level tasks; best model proves 41% on the hardest project without human lemmas, at about $96 per task.
- SysMoBench (ICLR 2026): LLM-written TLA+ passes syntax about 100%, runtime 30–92%, trace conformance 46%, invariants 16–81%. Models often recite textbook protocols rather than modeling the implementation.
- Cargo-mutants adoption (2026): surviving mutants must be triaged. Some are equivalent (`>=` versus `>` where equality never occurs).
- Assertion coverage: every invariant has an executable assertion or check. The requirement is coverage, not a count. Pair each assertion with a check that it can fail.

If an agent claims a high proof rate without a verifier kernel in the loop, treat it as `ESTIMATE`, not `VERIFIED`.

## 7. Domain recipes (SkyeRay)

### 7.1 Fee, PnL, and hurdle arithmetic

- Claim, all terms in one unit:

  ```text
  round_trip_fee == fee(leg_a) + fee(leg_b) + gas(leg_a) + gas(leg_b)
  ```

- Integer or rational arithmetic only. No floats in the gate.
- E7 proptest over size, price, and fee tier. E3 Kani harness for no overflow on `u128`. E9 fixed vectors from a real tick.
- Mutant: replace the sum with `max(leg_a, leg_b)`. The test must fail.
- Mutant: flip `edge_bps > hurdle_bps` to `>=`. The equality boundary must fail.
- Does not prove: the venue’s actual charged fee, or a gas-price forecast.

### 7.2 Order lifecycle and submit gate

- E5 TLA+ or Quint spec: `Idle → Built → GatePassed → Submitted → Filled | Rejected`.
- Invariants: `submitted ⇒ gate_pass`; `broadcast ⇒ gate_pass`; `at_most_one_submit_per_tick`.
- Add an E0.5 harness for the gate API and trace replay against recorded ticks.
- The refusal log line is an E6 monitor: a pure function over the log struct, property-tested.
- Mutant: delete the gate check. The test must fail.

### 7.3 Crypto and encoding

- Pin authoritative vectors: BIP-32 vectors 1–5; Ethereum consensus and execution spec tests; Monero CLSAG vectors when that code is in scope.
- E10 Miri for unsafe. E3 Kani for slice indexing and panic-free arithmetic.
- Never claim “signature valid” from inspection. Only a vector or a verifier counts.
- Record the vector revision. A vector for an older fork is not evidence.

### 7.4 Protocol adapter and RPC

- E1 differential test: same inputs to your parser and to a reference implementation. Compare normalized output.
- E7 schema fuzz with syntactically valid and invalid JSON-RPC inputs.
- Replay recorded venue responses. Assert parse, normalize, and book equal the recorded book.
- Does not prove: that the venue will behave the same tomorrow.

### 7.5 Concurrency

- Loom for atomics and lock-free paths. Miri for UB. TLA+ or P for protocol-level races. None is exhaustive over real schedules by itself.
- A P or TLA+ model must be trace-replayed. Model-only is `MODEL_ONLY`.

### 7.6 Supply chain

- Record the advisory DB timestamp and run `cargo audit`, `cargo deny check`, and `cargo vet`.
- An advisory scan is a lower bound on supply-chain risk, not a clearance.

### 7.7 Inline assembly and FFI

- Lift to pure Rust where possible. Otherwise axiomatize and mark the axiom in `Does not prove`.
- Foreign functions are outside Miri. Do not claim Miri coverage over FFI.

## 8. Red flags (the claim fails)

- “tests pass” with no named property.
- A fuzz harness presented as a specification (`SPEC_SHALLOW`).
- An LLM-written TLA+ or Verus spec not checked against the authority or replayed.
- proptest at default cases presented as proof.
- A Kani run with no `unwind` bound recorded.
- Miri on one execution presented as exhaustive.
- Mutation score not measured for an invariant test, or equivalent survivors not triaged.
- Authority not cited, or cited without a revision or date.
- The claim quantifies “all inputs” but the evidence is an example.
- Verifier `trusted`, `assume`, or preconditions left unlisted.
- A spec vector older than the fork the code targets.
- A production failure that “passed every gate”. Fix the interface so the condition is visible. Do not only add another gate.
- Self-grading: the same agent authored the oracle for the bug it also wrote. Use an independent authority, vector, or human-defined invariant.
- An 11-column ledger, or any ledger that drops `Child / disposition` or `Extension`, while the prose still talks about child claims or module notes.

## 9. Stop conditions

Session state is exactly `WORKING` or `DONE`. `DONE` means every in-scope claim is promoted or has an accepted scope-limit. Any open required gap means the session state is `WORKING`.

A missing child claim is a session-stop for that branch only. The stop is visible: the parent stays unpromoted, and the session state token is `WORKING`. It does not abandon other in-scope work, and it does not add a second, unnamed halt.

- No authority exists: `UNVERIFIED[no-authority]`. This is an acceptable row. If the claim was required, the session stays `WORKING`.
- The tool cannot model the construct: `UNVERIFIED[tool-cannot-model]`.
- The cheapest rung costs more than the claim is worth: `ESTIMATE(unverified)`, and label it.
- The claim depends on external state (fills, fees charged, latency): not provable offline. Measure and label `ESTIMATE`.
- The spec is shallower than the claim: do not promote. Build the harness. Session stays `WORKING`.
- A gap has no child and no accepted scope-limit: session-stop for that branch (§10). Halt promotion of the parent. Report `WORKING`. Continue every non-blocked in-scope item. `DONE` is not a valid answer to an open child.

## 10. Gap and regression closure

When a `Does not prove` gap exists, create a child claim. The child must reach `TESTED` before the parent moves to `TESTED`. After that, re-run the parent’s mutants. A survivor that used to die means the fix regressed, and the gap stays open.

No child claim, and no accepted scope-limit, is a session-stop (§9). Halt promotion of that branch. Report session state `WORKING`. Continue all non-blocked in-scope work. `DONE` is not a valid answer to an open child.

`scope-limit(out-of-scope-by-design)` requires `operator-acceptance:` in the `Child / disposition` cell. A remembered approval from a different task does not count. Module-specific notes go in `Extension`, not in a new column.

## 11. Authority map (where to look first)

| Domain | Authority |
| --- | --- |
| Bitcoin | BIPs (BIP-32/39/341 and the rest), Bitcoin Core test vectors, bitcoin/bips |
| Ethereum | ethereum/execution-specs, ethereum/consensus-specs, consensus-spec-tests, EIPs |
| Solana | Agave and Solana docs, SPL Token spec, program test vectors, Certora CVLR rules |
| Monero | Monero protocol docs, CLSAG paper, monero CLSAG or monero-oxide vectors |
| Venues | Venue API docs, recorded responses, a dated fee-tier snapshot |
| Rust std and unsafe | Rust Reference (UB), Miri, Kani harnesses |
| API usage | A verification harness and LTL call-order rules |

Record the revision or date for every authority. An undated authority is an estimate.

## 12. Sources (2026)

Re-fetch before citing a number in a `VERIFIED` row.

- Pre-QED: Environment Specifications for Agentic Verification (Nov 2026): <https://arxiv.org/abs/2611.15207>
- VeriHarness: Scaling Agentic Verification for Long-Horizon Tasks (Oct 2026): <https://arxiv.org/abs/2610.00972>
- VeriContest / Lean-backed Rust verifier (Oct 2026): <https://arxiv.org/abs/2610.03994>
- VeruSAGE-Bench (Dec 2025): <https://arxiv.org/abs/2512.18436>
- SysMoBench (ICLR 2026): <https://arxiv.org/abs/2509.23130>
- Kani: A Model Checker for Rust (ASE 2026): <https://arxiv.org/abs/2607.01504>
- Kani releases: <https://github.com/model-checking/kani/releases>
- VerusBelt (PLDI 2026): <https://doi.org/10.1145/3808325>
- Corten: Foundational Verification of Rust Programs (Sep 2026): <https://arxiv.org/abs/2609.04372>
- Certora AutoProver for Rust/Solana (2026): <https://www.certora.com/blog/autoprover-rust-formal-verification-solana>
- cargo-mutants changelog (27.1.0, Jun 2026): <https://mutants.rs/changelog.html>
- Miri: Practical Undefined Behavior Detection for Rust (Jan 2026): <https://dl.acm.org/doi/10.1145/3736194>
- Federated Formal Verification for production systems (Jun 2026): <https://arxiv.org/abs/2606.02019>
- All Your Assembly Belongs to Rust (Sep 2026): <https://dl.acm.org/doi/10.1145/3831586.3838148>
- Assertion density / verification synthesis (Aug 2026): <https://github.com/boshu2/agentops/blob/main/docs/research/formal-verification-for-agent-code-2026-08.md>

## 13. GitHub device authentication

Use this only after the operator explicitly asks for a push or a pull request. Do not ask them to paste a personal access token, deploy key, or password into the transcript.

1. Run `gh auth login --hostname github.com --git-protocol https --web` from a context that can print the one-time device code. If a browser cannot open, the same code is entered at <https://github.com/login/device>.
2. Stop and show the code and the URL. Wait until `gh auth status` reports the account that owns or has write access to `SkyeARR/skyeRay`.
3. Push a topic branch. Open a pull request. Do not force-push `master` or `main`. Do not put the token in a file that is committed.
4. If the stored credential is a plain file because no secret store exists, do not print that file. `gh` reads it. The operator can revoke the OAuth grant from GitHub settings.
