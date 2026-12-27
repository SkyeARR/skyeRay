# Security

This repository is a research prototype of a gated desk. No-argument `skye` boots the production composition and runs the resident loop. It broadcasts only after the policy gates, and an unprovisioned boot fails closed. A capital ticket is consumed by `LiveCapital` and still does not hold a key. Live send uses a plan payload unless `SKYE_RAW_TX_HEX` is supplied as an emergency override.

## Reporting a vulnerability

Use GitHub private vulnerability reporting on this repository (Security → Advisories). Do not open a public issue, pull request, or discussion for an unfixed vulnerability.

There is no security email in this tree. If private reporting is disabled on the repository, that is a configuration gap for the owner to turn on. It is not permission to disclose in public.

Give the commit, the file, and what an attacker can do that the code claims it refuses. Do not include a live key, a customer record, or a payload that only works against someone else's deployment.

## Threat model

Defended in this tree, by tests:

- A role approving its own strategy, or any role moving live capital.
- Model text after `APPROVE` that contains `EXECUTE:`. That path journals `shell_refused` and returns an error. It does not start a shell.
- An API key without the operator grant calling halt, lock, assess, step, backtest, explore, or a mission route.
- A fact whose available time is after the decision, or a chain fact with no block height.
- A Bitcoin send without a journal token, and a send after a selector error. The fallback client is not that send.
- A UTXO broadcast of a non-hex string, a stale balance reported as success, or an RPC confirm error collapsed into `false`.
- A hybrid flag set without a signature that verifies over that digest.
- A watchdog tip loaded when `FS_APPEND_FL` is missing.
- A price served from the static fallback when there is no principal market.

Not defended here:

- A local owner. They can read process memory and `/proc/<pid>/environ`, clear an append-only flag if the kernel lets them, and write `<root>/.quarantine` or `.watchdog_baseline.json`. Those root paths are not in the signed map.
- A paraphrase of an injection needle that avoids the phrases in `untrusted_reason`. Homoglyphs and one layer of base64 of those phrases are folded. The function is not a boundary by itself.
- A transport, signer, or model host that a fork adds later. Ports are contracts. This tree does not review an implementation it does not contain.
- Supply-chain bugs in crates. `Cargo.lock` is pinned. `cargo vet` waivers are not audits (`docs/adr/0005-supply-chain-audit-plan.md`). `cargo audit`, `cargo deny`, and `scripts/supply-chain-report.sh --check` run in `.github/workflows/security-gates.yml`. A green vet job means every registry crate has a waiver or an audit entry. It does not mean a human reviewed the crate.
- Landlock on the no-argument desk. `check` and `watch` are confined. `--prove` on `sandbox-exec` expects `EACCES` for the no-argument, `keygen`, `trap`, and `baseline` paths (`policy/sandbox-floor.json`). That is a process-layer probe (Landlock + seccomp). It is not a container, gVisor, or microVM, and it does not by itself confine those four commands.
- A hardware security module opened inside this process. `hsm` loads a PKCS#11 module only when `SKYE_PKCS11_MODULE` and `SKYE_PKCS11_PIN` are present. The PIN is not written to an error string and is not stored in this repository. `kms` talks to an operator sidecar over HTTP and does not hold the private key. `auto` uses that sidecar when `SKYE_KMS_URL`, `SKYE_KMS_KEY_ID`, and `SKYE_KMS_PUBLIC_HEX` are all set, and does not fall back to the sealed software key if that config is rejected. The default pathway does not fall back to software when the HSM config is absent. This tree does not ship a token, a PIN, or an HSM key.

## Public market data

`SKYE_TAPE` is a local file of public trade prints. It is not a key, a signer, or an account. Kraken public Trades returns at most 1000 rows. The next page reuses `last` as `since` with no increment, and a repeated trade id is dropped. Bulk pulls wait 1500ms. The official Rust client is `kraken-sdk` 0.2.0 from `github.com/krakenfx/kraken-api-sdk` (not the crates.io crate of the same name). `deny.toml` refuses unknown git sources, so this binary does not link it. The book checksum used here is the same IEEE CRC-32 construction that SDK uses on wire strings. A longer file is not a private archive and not a profitable quote. `skye --run` broadcasts only after the policy gates and the live runner gates. The default path does not require `SKYE_LIVE_CONFIRM=yes` when `policy/desk-live.yaml` loads. The machine id is redacted from the probe line.

## What a report will not change by itself

Opening live capital is not a vulnerability fix. A send still needs an open HSM or KMS session, a confined runner, a funding signature, and the owner gates in `policy/desk-live.yaml`. The default is one owner. This tree does not contain an independent audit.
