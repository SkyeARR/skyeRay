# ADR 0012 — Feedback loop

* Status: proposed
* Date: 2026-12-15
* Deciders: SkyeARR (owner). Drafted by the build agent. Not accepted until the owner signs.

## Context

A model proposal could be mistaken for a policy change.

## Decision

A proposal carries a bounded integer delta (`MAX_DELTA` = 100), evidence hashes, and an owner signature. Without the signature the decision is `Held` and the constant does not move. An applied change names a rollback artifact that restores the previous value. The model proposes. The owner disposes.

Advanced raise: an unsigned proposal used to be indistinguishable from an edit. It is now a held artifact.

## Consequences

Policy-constant changes are owner commits, not model output.

## Open questions

* Which constants are in scope for the first epoch, and what is their unit?
