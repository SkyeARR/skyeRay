# Incident: remote bundle import stays blocked

Date: 2026-12-14

Status: blocked

Reason: remote bundle import blocked pending multi-indexer consensus and legal review.

Stage A of the model runner accepts only local paths that already match `manifest.json`. It does not download an inscription, does not fetch a remote model, and does not compile remote source. `compile_ordinance` remains a local, hash-checked `cc` invocation for a file already in the verified tree. That is not a remote import.

The runner is `run_verified_model` in `adapters/bundle`. The prompt is one argv element. Output is untrusted text and is not stored.
