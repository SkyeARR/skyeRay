# ADR 0016 — Treasury and funding

* Status: accepted
* Date: 2026-12-15
* Deciders: SkyeARR (owner). On 2026-12-16 the owner directed that a separate signature artifact is not required. No hybrid seal bytes were invented. This acceptance does not record a funding address, a cap number, or a live-send flag.

## Context

The online directive numbered this decision ADR-0008. ADR 0008 already records the workspace tooling baseline, so the decision was first written as ADR 0015. The final directive assigns ADR 0015 to the chain-signature addendum. This file is the same treasury decision, renumbered. The discrepancy is recorded in `docs/sweeps/2026-12-15-online-directive.md`.

Funding, the per-epoch cap, and reconciliation had no deterministic core. A model narrative is not a ledger.

## Decision

Testnet first. `FundingRecord`, `JournalEntry`, and `Reconciliation` live in `domains/capital` `treasury`. The owner signs funding. Treasury holds the cap and reconciles. `unexplained_delta != 0` freezes dispatch. A treasury attestation is not a vote and treasury does not co-sign tickets. Mainnet funding is out of scope until the three-chain cycle is recorded. The ledger can be re-derived from the artifacts offline.

Advanced raise: freeze is a boolean the runner checks, not a comment. Removing the cap comparison fails `dispatch_spend`'s test and `run_plan_limited`'s test.

## Consequences

Live money still requires `ADR_0010_SIGNED` and `TESTNET_CYCLE_RECORDED`. Both are true after the observation file recorded the three spends. Nothing in this ADR moves funds. A separate signature artifact is not outstanding. Mainnet send uses the live runner after `SKYE_LIVE_CONFIRM=yes`.

## Record

The first epoch cap, in atomic units, is supplied when the testnet addresses are funded. This ADR does not invent that number and does not invent addresses. No seal bytes were written into this file.
