# ADR 0014 — Dual-path model adapter

* Status: accepted 2026-12-20 by SkyeARR
* Date: 2026-12-15
* Deciders: SkyeARR (owner). Accepted.

## Context

There was no single trait for "who answers a role prompt", and no record of whether the model was schema-constrained.

## Decision

`ModelBackend` has three kinds: `grok_bot_connector`, `xai_api`, and `local`. Routing is a `RoutePolicy` value. Every response stores `prompt_hash`, `input_hash`, `raw_hash`, `output_hash`, and `structured_outputs: bool`. The model id is configuration. Nonconforming output is `Refused`. The xAI key stays in the vault. A per-role cost ceiling is configuration, not enforced in this reference because no client is wired. Grok Bot is evaluated as an insight channel (`grok_bot_is_role_executor` is false).

Advanced raise: `structured_outputs: false` stays distinguishable from `true` after validation. Dropping the flag was the rejected simplification.

## Consequences

No new HTTP client and no new model SDK are added. Callers pass bytes in. Wiring a live client is a later ADR acceptance plus a dependency review.

## Amendment (final directive, accepted)

`can_execute_role` is the backend split. `grok_bot_connector` returns false and is an insight channel. `route_role` refuses that backend, including as `fallback`. `prompt_hash` is the single function `model_path::prompt_hash` (ADR 0009). `structured_outputs: false` stays distinguishable from `true`. Fallback is an explicit field on `RoutePolicy` (`None` is no fallback), not an implicit retry. Per-role cost ceiling and the golden set remain owner inputs; the harness counts schema conformance and does not call a network. Acceptance does not add a model SDK. A live client still needs a dependency review.
