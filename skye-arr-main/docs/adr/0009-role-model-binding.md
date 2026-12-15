# ADR 0009 — Role-model binding

* Status: proposed
* Date: 2026-12-15
* Deciders: SkyeARR (owner). Drafted by the build agent. Not accepted until the owner signs.

## Context

Roles today store artifacts. A model can be asked to narrate. Nothing bound the prompt, the temperature, or where inference runs.

## Decision

Each role gets a schema, a `prompt_hash`, temperature 0, and a configured model id. The model has no tools and no keys. Inference runs outside the confined trading process. Output that fails the schema is a `Refused` artifact, not a guess. `structured_outputs` is recorded so a later check is distinguishable from a model-constrained one.

Advanced raise: the silent "the model said so" path is now a typed artifact that cannot arm a ticket.

## Consequences

A new egress to a model vendor needs the owner's signature on this ADR before it is enabled. Until then the backends in `model_path` only classify bytes the caller already has.

## Open questions

* Which model id is the default stable name on the day this is signed?
* Does temperature stay 0 for every role, or only for the ones that emit JSON?
