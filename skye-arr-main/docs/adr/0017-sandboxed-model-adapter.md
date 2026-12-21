# ADR 0017 — Sandboxed downloaded OSS model adapter

* Status: accepted 2026-12-20 by SkyeARR
* Date: 2026-12-16
* Deciders: SkyeARR (owner). Accepted.

## Context

A downloaded model is untrusted input. An inscription id is not a license to execute whatever bytes arrived. The runner must not hold a vendor key, and it must not treat model output as a ticket field.

## Decision

The adapter does the following and refuses otherwise:

1. The manifest inscription id names a hash list and a pinned source-repository URL. The inscription does not carry executable code.
2. Every file is checked against its SHA-256 before use. A mismatch refuses. A tokenizer of the wrong size refuses.
3. `ordinance.c` is compiled inside the Landlock ruleset, from the verified tree only. A compile failure refuses.
4. The process is invoked with the verified model and tokenizer, with a bound on time and memory. There is no vendor key in the adapter.
5. The output is untrusted input to the desk. It does not arm a ticket and it does not call `sign`.

The download path fetches only from the pinned `https://` source. Each file is written only after its SHA-256 matches. A mismatch leaves no trusted tree. `ordinance.c` is compiled by `sandbox-exec --compile` inside a Landlock ruleset whose writable path is the verified tree. The compiled output is untrusted text.

## Consequences

No new crate is added by this decision. The fetch uses rustls 0.23 and `webpki-roots`, already in the lockfile. Default CI does not dial the source repository. Model output still does not arm a ticket and does not call `sign`.
