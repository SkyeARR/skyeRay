# ADR 0016 — Treasury and funding

* Status: proposed
* Date: 2026-12-15
* Deciders: SkyeARR (owner). Drafted by the build agent. Not accepted until the owner signs.

## Context

The online directive numbered this decision ADR-0008. ADR 0008 already records the workspace tooling baseline, so the decision was first written as ADR 0015. The final directive assigns ADR 0015 to the chain-signature addendum. This file is the same treasury decision, renumbered. The discrepancy is recorded in `docs/sweeps/2026-12-15-online-directive.md`.

Funding, the per-epoch cap, and reconciliation had no deterministic core. A model narrative is not a ledger.

## Decision

Testnet first. `FundingRecord`, `JournalEntry`, and `Reconciliation` live in `domains/capital` `treasury`. The owner signs funding. Treasury holds the cap and reconciles. `unexplained_delta != 0` freezes dispatch. A treasury attestation is not a vote and treasury does not co-sign tickets. Mainnet funding is out of scope until the three-chain cycle is recorded. The ledger can be re-derived from the artifacts offline.

Advanced raise: freeze is a boolean the runner checks, not a comment. Removing the cap comparison fails `dispatch_spend`'s test and `run_plan_limited`'s test.

## Consequences

Live money still requires the owner's signature on this ADR and on ADR 0010. Nothing here moves funds.

## Record

The first epoch cap, in atomic units, is supplied by the owner when the owner funds the testnet addresses. This ADR does not invent that number. Status stays proposed until the owner signs. The owner signature is recorded separately from this text.
