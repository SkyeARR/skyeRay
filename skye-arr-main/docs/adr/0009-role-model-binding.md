# ADR 0009 — Role-model binding

* Status: accepted 2026-12-20 by SkyeARR
* Date: 2026-12-15
* Deciders: SkyeARR (owner). Accepted.

## Context

Roles today store artifacts. A model can be asked to narrate. Nothing bound the prompt, the temperature, or where inference runs.

## Decision

Each role gets a schema, a `prompt_hash`, temperature 0, and a configured model id. The model has no tools and no keys. Inference runs outside the confined trading process. Output that fails the schema is a `Refused` artifact, not a guess. `structured_outputs` is recorded so a later check is distinguishable from a model-constrained one.

Advanced raise: the silent "the model said so" path is now a typed artifact that cannot arm a ticket.

## Consequences

A new egress to a model vendor needs the owner's signature on this ADR before it is enabled. Until then the backends in `model_path` only classify bytes the caller already has.

## Amendment (final directive, accepted)

`prompt_hash` is SHA-256 of the prompt bytes, defined once as `model_path::prompt_hash`. Temperature is 0 for every signed output. The configured model id is the model version. Narrative text is a separate field and is not the signed output. A refusal artifact carries `raw_hash`, the schema id, and the error path. The pinned model id is configuration, not an alias. `seed`, `usage`, and `structured_outputs` are recorded. The model has no tools and no keys. Inference runs outside the sandbox. Output that fails the schema is `Refused`. Acceptance records the binding. It does not add a model SDK or a new HTTP client.
