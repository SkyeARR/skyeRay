# Proposed audit text

Status: unsigned. This is not a `cargo vet` certification. The build agent did not run `cargo vet certify`.

The owner signs an audit by importing or writing `[[audits.<crate>]]` in `supply-chain/audits.toml` with a real delta, a criteria of `safe-to-deploy` for runtime crates, and notes. Until that file has entries, every registry crate is a waiver.

On 2026-12-15, `scripts/supply-chain-report.sh --check` reported 181 registry packages, 181 waivers, 0 audits. Suggested first reviews, all currently `safe-to-deploy` waivers:

| Crate | Class | Needs |
| :--- | :--- | :--- |
| argon2 0.5.3 | cryptography | safe-to-deploy |
| chacha20poly1305 0.10.1 | cryptography | safe-to-deploy |
| ed25519-dalek 2.2.0 | cryptography | safe-to-deploy |
| rustls 0.23.48 | cryptography, networking | safe-to-deploy |
| rustls-webpki 0.103.17 | cryptography | safe-to-deploy |
| aws-lc-rs 1.19.0 and aws-lc-sys 0.47.0 | cryptography, build script | safe-to-deploy (sys crate includes a build script) |
| ring 0.17.14 | cryptography | safe-to-deploy |
| subtle 2.6.1, zeroize 1.9.2 | cryptography | safe-to-deploy |
| sha2 0.10.9, sha3 0.10.9 | cryptography | safe-to-deploy |
| tokio 1.54.1, mio 1.2.5, webpki-roots 1.0.12 | networking | safe-to-deploy |
| libc 0.2.191, nix 0.32.0, seccompiler 0.4.0, landlock 0.4.8 | unsafe boundary | safe-to-deploy |

`safe-to-run` is the cargo-vet criterion for tools that are not linked into the binary. This plan does not move `cc` or `cmake` to that criterion. That is an owner edit.

Do not treat `supply-chain/skye-arr.cdx.json` as an audit. It is a lockfile SBOM attested with the binary.
