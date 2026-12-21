# Incident: remote bundle import stays blocked

Date: 2026-12-14

Status: closed 2026-12-20. ADR 0017 is accepted.

The download path fetches a pinned `https://` source and writes a file only after its SHA-256 matches the inscription. A mismatch refuses. `compile_ordinance` runs `cc` through `sandbox-exec --compile` on the verified tree. Model output stays untrusted text.

The runner is `run_verified_model` in `adapters/bundle`. The prompt is one argv element. Output is untrusted text and is not stored.
