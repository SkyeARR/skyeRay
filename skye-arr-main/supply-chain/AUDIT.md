# Supply-chain audit criteria

`cargo vet` is the trust gate. `scripts/sbom-check.sh` regenerates the lockfile SBOM and fails CI when the committed file differs. The SBOM is still not a `cargo vet` audit. Baseline exemptions remain waivers until an `[[audits]]` row is written.

Runtime crates must meet `safe-to-deploy` before they are accepted:

- The crate is not known to load code from the network at build time.
- The crate does not require disabling `unsafe_code` in this workspace.
- A new crate, or a new version of a crate, that is neither listed in `supply-chain/audits.toml` nor explicitly exempted in `supply-chain/config.toml` fails `cargo vet`.

Exemptions in `config.toml` are baseline waivers for versions that were already in `Cargo.lock` when vet was adopted. A waiver is not a review. Delete it when that version is audited for real.

`safe-to-run` is not used. This workspace ships binaries, so the bar is `safe-to-deploy`.
