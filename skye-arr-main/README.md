# SkyeAR workspace

This directory is the Cargo workspace. The repository [README](../README.md) says what the desk is for. Run commands from here.

```sh
cargo test -p chain-adapters
cargo clippy -p chain-adapters --all-targets
cargo run -p integrity --bin codebase-watchdog -- --help
```


Posture: Commands run from this directory. The desk behavior is the repository README and SECURITY.md, not this file. cargo test is the check. Isolation-sensitive tests are intended to run under cargo nextest; cargo test --doc remains the doctest command. `cargo clippy --workspace --all-targets --locked -- -D warnings` is the shipping gate. Live send is refused unless `--live`, `SKYE_LIVE_CONFIRM=yes`, and an `https://` URL are all set. `sandbox-exec` is the seccomp, Landlock, and resource-limit helper for a local model runner. Its floor is `policy/sandbox-floor.json` (Landlock owns paths, seccomp owns syscalls); `--prove` walks that table. `--prove` starts a reaper that deletes `skye-prove-<pid>` after the process exits, because Landlock cannot later grant `RemoveFile`. Remote bundle import is blocked. The HTTPS client is the hand-rolled HTTP/1.1 codec in `adapters/jsonrpc`; see `docs/adr/0001-http-stack.md`. TLS record nonces are `policy/crypto-primitives.md`, not that ADR.
