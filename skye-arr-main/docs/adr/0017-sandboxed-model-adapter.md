# ADR 0017 — Sandboxed downloaded OSS model adapter

* Status: proposed
* Date: 2026-12-16
* Deciders: SkyeARR (owner). Drafted by the build agent. Not accepted until the owner signs.

## Context

A downloaded model is untrusted input. An inscription id is not a license to execute whatever bytes arrived. The runner must not hold a vendor key, and it must not treat model output as a ticket field.

## Decision

The adapter, when this ADR is signed, does the following and refuses otherwise:

1. The manifest inscription id names a hash list and a pinned source-repository URL. The inscription does not carry executable code.
2. Every file is checked against its SHA-256 before use. A mismatch refuses. A tokenizer of the wrong size refuses.
3. `ordinance.c` is compiled inside the Landlock ruleset, from the verified tree only. A compile failure refuses.
4. The process is invoked with the verified model and tokenizer, with a bound on time and memory. There is no vendor key in the adapter.
5. The output is untrusted input to the desk. It does not arm a ticket and it does not call `sign`.

Until this ADR is signed, the runner accepts only a local tree that already matches `manifest.json`. It does not download an inscription.

## Consequences

Implementing the download path is follow-on code and stays fail-closed while this ADR is proposed. No new crate is added by this decision.
