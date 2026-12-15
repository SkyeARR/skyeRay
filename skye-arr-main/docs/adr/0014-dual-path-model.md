# ADR 0014 — Dual-path model adapter

* Status: proposed
* Date: 2026-12-15
* Deciders: SkyeARR (owner). Drafted by the build agent. Not accepted until the owner signs.

## Context

There was no single trait for "who answers a role prompt", and no record of whether the model was schema-constrained.

## Decision

`ModelBackend` has three kinds: `grok_bot_connector`, `xai_api`, and `local`. Routing is a `RoutePolicy` value. Every response stores `prompt_hash`, `input_hash`, `raw_hash`, `output_hash`, and `structured_outputs: bool`. The model id is configuration. Nonconforming output is `Refused`. The xAI key stays in the vault. A per-role cost ceiling is configuration, not enforced in this reference because no client is wired. Grok Bot is evaluated as an insight channel (`grok_bot_is_role_executor` is false).

Advanced raise: `structured_outputs: false` stays distinguishable from `true` after validation. Dropping the flag was the rejected simplification.

## Consequences

No new HTTP client and no new model SDK are added. Callers pass bytes in. Wiring a live client is a later ADR acceptance plus a dependency review.

## Open questions

* What is the cost ceiling per role, in the vendor's unit?
* Which golden set does the owner want frozen for the first evaluation?
