# ADR 0005 — Supply-chain audit plan

* Status: accepted 2026-12-18 by SkyeARR. This is still a plan, not a certification.
* Date: 2026-12-15
* Deciders: SkyeARR (owner). Accepted as a plan. No audit entry was written.

## Context

Supply-chain gate is waivers, not audits. `cargo vet` is the gate, but baseline exemptions are waivers. The SBOM is best-effort and not a CI failure.

`supply-chain/audits.toml` has a header and no audits. `supply-chain/config.toml` holds the exemptions. An exemption is not a certification.

## Decision

This ADR is a plan, not an audit. Nothing here certifies a crate.

`scripts/supply-chain-report.sh --check` fails when a registry crate in `Cargo.lock` has neither an exemption nor an audit entry. On 2026-12-15 that report was 181 registry packages, 181 waivers, 0 audits. The CI vet job runs the script.

Criteria, from cargo-vet:

* `safe-to-deploy` means the crate will be compiled and run, including build scripts. Every runtime crate in this lockfile needs it. That is the column the waivers already claim, without an audit.
* `safe-to-run` is for build-only or test-only tools that are not linked into `skye`. This tree currently waives registry crates as `safe-to-deploy` even when they are build scripts (`cc`, `cmake`, `aws-lc-sys`). Reclassifying those to `safe-to-run` is an owner edit, not an agent certification.

Risk classes the report tags (heuristic, not a review):

* Cryptography, needs `safe-to-deploy` before any "audited" claim: `argon2`, `aws-lc-rs`, `aws-lc-sys`, `blake2`, `chacha20`, `chacha20poly1305`, `ed25519-dalek`, `fiat-crypto`, `ring`, `rustls`, `rustls-webpki`, `sha2`, `sha3`, `subtle`, `zeroize`.
* Custom cryptography is not reviewed by a RUSTSEC id. The criteria are: the primitive is in the approved set (SHA-256, SHA-384, SHA-512, SHA3-256, BLAKE2, XChaCha20-Poly1305, ChaCha20-Poly1305, AES-GCM via the existing provider, Argon2id, Ed25519, ML-DSA-65), an ADR names it before use, and an unstandardized cipher is refused. A RUSTSEC id is a vulnerability record, not a certification. `RUSTSEC-2025-0134` is the reqwest / `rustls-pemfile` PEM issue named in ADR 0001; this tree does not depend on either crate. Absence of a RUSTSEC id is not an audit.
* Networking: `tokio`, `mio`, `rustls`, `webpki-roots`.
* Unsafe or build scripts: `libc`, `nix`, `seccompiler`, `landlock`, `aws-lc-sys`, `cc`, `cmake`.

`supply-chain/audit-plan.md` is the text the owner would sign. The agent did not run `cargo vet certify`.

The SBOM is generated from `Cargo.lock` by `scripts/sbom.sh` and is a subject of `actions/attest-build-provenance` in `.github/workflows/build.yml`. It is bound to the build. It is still not an audit.

Rejected: deleting the waivers so `cargo vet` fails closed tonight. That stops the build without producing a review.

Rejected: writing `[[audits.*]]` entries from this session. That would forge a certification.

Advanced raise: a new crate cannot land on a waiver-shaped silence. The lockfile gate fails. The SBOM is no longer best-effort.

## Consequences

Adding a crate requires an exemption (still a waiver) or a real audit entry, and the report will say which. The owner remains the signer.

## Open questions

Answered by the owner:

* Certify the cryptography crates first, in the order named above. This acceptance does not run `cargo vet certify` and does not write `[[audits]]`.
* Build-script crates stay on their `safe-to-deploy` waivers until a real review. Waivers are not deleted.
