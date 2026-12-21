# SkyeAR workspace

This directory is the Cargo workspace. The repository [README](../README.md) says what the desk is for. Run commands from here.

```sh
cargo test -p chain-adapters
cargo clippy -p chain-adapters --all-targets
cargo run -p integrity --bin codebase-watchdog -- --help
```


Posture: Commands run from this directory. The desk behavior is the repository README and SECURITY.md, not this file. ADRs 0001–0020 are accepted. cargo test is the check. Isolation-sensitive tests are intended to run under cargo nextest (`.config/nextest.toml` profile `ci`); cargo test --doc remains the doctest command. `cargo clippy --workspace --all-targets --locked -- -D warnings` is the shipping gate. Workspace lints set `unsafe_code = "forbid"` for crates that opt in. `landlock-abi` sets `deny` instead, because `forbid` cannot be relaxed and that crate is the syscall boundary (`docs/adr/0008-workspace-tooling-baseline.md`). The no-argument desk is the default live path and sends only after the policy gates. An `https://` URL is still required for a live submit. Solana submits name `encoding` `base64`. `skye --e2e-dry-run` runs the mock tier only. `sandbox-exec` is the seccomp, Landlock, and resource-limit helper for a local model runner. Its floor is `policy/sandbox-floor.json` (process layer: Landlock owns paths, seccomp owns syscalls; not a container or microVM); `--prove` walks that table. `--prove` starts a reaper that deletes `skye-prove-<pid>` after the process exits, because Landlock cannot later grant `RemoveFile`. Remote bundle import checks the pinned source and every file hash before use (`docs/adr/0017-sandboxed-model-adapter.md`). `sandbox-exec --compile` builds `ordinance.c` on that verified tree. The HTTPS client is the hand-rolled HTTP/1.1 codec in `adapters/jsonrpc`; see `docs/adr/0001-http-stack.md` (Status: accepted, Option A). That codec decodes chunked bodies up to the body cap. TLS record nonces are `policy/crypto-primitives.md`, not that ADR. `scripts/sbom-check.sh` fails CI when the committed SBOM does not match `Cargo.lock`. Waivers are not audits. The HSM token stays closed until a PKCS#11 module and PIN are present. Do not commit a PIN, token backup, or live key. Provenance claimed for release builds is SLSA Build L2, not L3. Operator runbooks are in `docs/runbooks/`.
