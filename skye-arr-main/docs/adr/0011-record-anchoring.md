# ADR 0011 — Record anchoring

* Status: proposed
* Date: 2026-12-15
* Deciders: SkyeARR (owner). Drafted by the build agent. Not accepted until the owner signs.

## Context

Artifacts were hashed. They were not linked, and there was no offline re-derivation of a chain.

## Decision

Canonical form is sorted `key=value` lines. Each link stores `prev`, a per-role sequence, and an epoch. The offline verifier recomputes SHA-256. The inclusion-proof field exists and must be empty until a Rekor (or equivalent) dependency is accepted. A non-empty proof fails closed because this build cannot check it.

Advanced raise: a hash that does not chain is no longer treated as an anchor. The alternative was to call the per-artifact SHA-256 an anchor. That alternative is rejected.

## Consequences

Adding a transparency-log client is a new dependency and needs an exemption or a real audit, plus the owner's signature. This ADR does not add that crate.

## Open questions

* Which log, if any, does the owner want, and who operates the witness keys?
