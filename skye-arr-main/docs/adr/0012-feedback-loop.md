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

## Record

The first epoch has one policy constant: `MAX_DELTA`, an integer count, not a price and not a currency unit. A proposal's evidence list must include the SHA-256 of a held-out evaluation. The model does not apply the delta. An empty owner signature stays `Held`. This record closes the question of which constant and which unit. Status stays proposed.
