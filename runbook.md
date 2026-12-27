# Runbook

How to operate this tree. The README is the product description. This file is the order of commands, what each one does, what a clone can trust, and what is still unproven. Packages under `skye-arr-main/.agents/skills/` are reference material for claim discipline. They are not this runbook.

Checked against master `4de15f94b507fbe7ca63897381ed97fd6974c274` on a Linux host that reported `6.12.8` and then refused Landlock with `ENOSYS`. A kernel version string is not proof the feature is on.

Do not boot bare `skye` on a machine that can reach a funded signer. No-argument `skye` is the live desk. It loads `policy/desk-live.yaml` and can broadcast after the gates. `SKYE_OFFLINE=1` holds sends. It is not a substitute for an open HSM being absent.

## Order

Run these from `skye-arr-main/` unless a step says otherwise. `skyeray` does not exist until step 4, so the first build is `cargo`, not `skyeray build`.

1. Install the pinned Rust toolchain. `skye-arr-main/rust-toolchain.toml` is channel `1.99.0` with clippy and rustfmt. The workspace `rust-version` is 1.95. CI uses 1.99.0.
2. Install Zig **0.17.1** before any Cargo build that compiles `skye-zig`. `zig/ffi/build.rs` runs `zig build`. Without it, `cargo build -p skye` fails in that build script.

   ```sh
   sh scripts/install-zig.sh
   export PATH="$HOME/.local/bin:$PATH"
   zig version   # must print 0.17.1
   ```

   The script checks the tarball SHA-256, then extracts with `--no-same-owner`. A filesystem that cannot `chown` to the tarball's uid used to abort the extract before `zig` was on `PATH`.

3. Stay offline unless you mean to dial.

   ```sh
   export SKYE_OFFLINE=1
   ```

4. Build the desk and the watcher. This is the first compile. It produces `target/debug/skye`, `ray`, `skyeray`, and `codebase-watchdog`.

   ```sh
   cargo build --locked -p skye -p integrity
   ```

   A full workspace build is `cargo build --locked --workspace`. `skyeray build` is that workspace build, and it sets `SOURCE_DATE_EPOCH=1700000000`, `CARGO_INCREMENTAL=0`, and a `RUSTFLAGS` remap only when those variables are unset.

5. Read-only words. These do not need Landlock. Measured here: both exited 0, `broadcast=0`, and the ATA line said `dialed=false`.

   ```sh
   ./target/debug/skye usdc-quote
   ./target/debug/skye ata-balance
   ```

   The old flags exit 2 and name the new form. Measured: `./target/debug/skye --usdc-quote` printed `use skye usdc-quote` and exited 2. Same for `--live`, `--dry-run`, `--run`, and the rest of the list in `bins/skye/src/cli.rs`. The live and paper words are `skye run --live`, `skye run --dry-run`, and `ray trade`. `ray` does not sign and does not broadcast.

6. Test the desk crate.

   ```sh
   cargo test --locked -p skye
   ```

   On this host the library suite passed (39). The `cli_refactor_falsifier` suite passed 24 and failed 3. The failures were the host, not a rewritten assertion:

   | Test | Result here | Why |
   | --- | --- | --- |
   | `skye_trade_can_broadcast_and_ray_trade_never_does` | exit 2 | `signer refused: hsm://desk/signer token is not open` |
   | `skyeray_watchdog_keygen_writes_default_key` | exit 2 | Landlock `ENOSYS` |
   | `skyeray_subcommands_do_not_open_a_socket` | fail | `strace` is not installed |

   Do not delete those tests to make this host green. Install `strace`, boot a kernel with `CONFIG_SECURITY_LANDLOCK`, or leave the HSM row unproven.

7. Landlock, then the watchdog. `codebase-watchdog landlock-selftest --lane enforce` must exit 0 and print `restrict_self: 0` before keygen, baseline, check, or watch. On this host `--lane enforce` exited 3 and printed `landlock: ENOSYS`. Keygen then refused and wrote no key. `uname -r` was still `6.12.8`.

   When the enforce lane is actually green, the order is:

   ```sh
   ./target/debug/codebase-watchdog keygen --out-dir /var/lib/skye/watchdog-keys
   ./target/debug/codebase-watchdog trap /path/to/tree
   ./target/debug/codebase-watchdog baseline /path/to/tree \
     --signing-key /var/lib/skye/watchdog-keys/default.key \
     --public-key /var/lib/skye/watchdog-keys/default.pub
   ./target/debug/codebase-watchdog check /path/to/tree \
     --public-key /var/lib/skye/watchdog-keys/default.pub
   ```

   Keygen prompts twice. The passphrase is at least 12 characters. It refuses to overwrite an existing `default.key` or `default.pub`. The private file is mode `0600`. Put the directory outside the repository. `skyeray watchdog …` only forwards arguments to the `codebase-watchdog` that sits next to the `skyeray` binary. Check itself: 0 no differences, 1 differences, 2 fatal. The Landlock lane codes are the ones in `policy/confinement.md`: 3 `ENOSYS`, 4 ABI below the required set or `EOPNOTSUPP`, 5 a canary, thread count, or filter did not match, 6 the requested lane is not this kernel.

8. Record Domain oracle, separate from Cargo. It needs the `cryptography` package and Zig on `--zig`. MCP checks skip when `mcp` cannot be imported. When `zig` is absent, `CoreTests.setUpClass` skips the entire class, including the pure Python oracles, and the process can still exit 0 after `Ran 0 tests`. That exit does not prove those oracles.

   ```sh
   python3 .agents/skills/skye-record-domain/scripts/selftest.py --zig "$(command -v zig)"
   ```

   Measured here, with Zig 0.17.1 on `PATH`: 7 passed, 1 skipped (`mcp` not installed), exit 0. That does not promote any `REC-*` row. The ledger still contains `<sha256-after-run>` placeholders, and `check_claim_ledger.py` rejects those on purpose.

9. Supply chain, after the desk tests, and only if the tools are installed. CI runs them from `.github/workflows/security-gates.yml`. They were not installed on this host, so they were not re-run.

   ```sh
   cargo clippy --workspace --all-targets --locked -- -D warnings
   cargo audit
   cargo deny check
   cargo vet
   sh scripts/repro-check.sh
   sh scripts/sbom.sh
   ```

   `scripts/closed-desk-check.sh` is the local stand-in. Its comment says the token that pushes the tree cannot edit `.github/workflows`. It checks that no domain crate depends on an adapter, then runs an offline test slice.

`scripts/tri-leg-dry-run.sh` is not in the default order. It calls `skye usdc-quote`, `skye ata-balance`, and the historical `--arb` path. It exits 2 if `SKYE_ARB_SIGN=yes` and `SKYE_SIGNER_PASSPHRASE` is unset. It does not invent a passphrase. It was not executed in this pass.

## What talks, and what must not

| Command | Does | Must not |
| --- | --- | --- |
| `skye` | Live resident loop from `policy/desk-live.yaml` | Be the first thing you run on a funded host |
| `skye run` | Same loop, under the `run` word | |
| `skye run --dry-run` | Sign one plan, do not broadcast | |
| `skye run --live`, `skye trade` | One live plan after owner signature and journal credit | Run without those gates |
| `ray`, `ray trade`, `ray buy`, `ray sell` | Paper loop, `broadcast=0`, `signed=0` | Reach the signer |
| `skye usdc-quote`, `skye ata-balance` | Local quote and ATA record | Dial |
| `skye health`, `skye balance`, `skye check` | Dial reads | Send |
| `skyeray` | Cargo and the watchdog | Trade. A desk sentence exits 2 and prints `does not trade` |
| `codebase-watchdog` | Dual-signed tree (Ed25519 and ML-DSA-65) | Trade, or keep its private key in git |

`SKYE_SIGNER_BACKEND` is `software`, `kms`, `hsm`, or `auto`. `hsm` is `hsm://desk/signer` and opens only when `SKYE_PKCS11_MODULE` and `SKYE_PKCS11_PIN` are set. The PIN is not in this repository. `SKYE_OWNER_SIG` and `SKYE_JOURNAL_CREDIT` are the live funding gates. Do not put them in a shell history you commit.

The default owner is one person. `policy/desk-live.yaml` sets `approvers_required: 1`. The two gates are a typed confirmation bound to the plan hash, then the hybrid seal. Ed25519 + ML-DSA-65 is one approver and two algorithms. Set `approvers_required: 2` only when a second person holds a different name and a different fingerprint. The dashboard does not sign and does not send. Bare `skye` does not open it:

```sh
./target/debug/skyeray dashboard
```

It binds `127.0.0.1:8741`, prints a URL with the session token in the fragment, and tries `xdg-open`. The token is not written to disk. The page reads `GET /api/v1/desk` and `GET /api/v1/events`. A typed confirmation that does not contain the first 8 hex characters of the plan hash is refused, and the same text cannot be reused for a different plan. Binding the text does not produce a signature. The seal still has to be checked by the existing verifier over that payload. Cards that say UNVERIFIED were not measured.

Incident, key rotation, monitoring, and reconciliation stay in `skye-arr-main/docs/runbooks/`. Those files assume you already know the order above.

## Repository map

Workspace root is `skye-arr-main/`. Git root also holds `README.md`, `SECURITY.md`, `.github/workflows/`, and `.verification/`.

| Path | What it is |
| --- | --- |
| `domains/` | Trading logic. A domain crate must not depend on an adapter. |
| `ports/` | Contracts. No sockets in the chain port. |
| `adapters/` | The outside world: chain, RPC, HSM, signer, integrity, model. |
| `bins/skye` | `skye`, `ray`, and `skyeray`. |
| `bins/integrity` | `codebase-watchdog`. |
| `bins/mission` | Mission process. Exits 2 unless dry-run with a manifest and a public key. |
| `bins/sandbox-exec`, `bins/probe`, `bins/cross-arb` | Sandbox, probe, and the Whirlpool spread tool. |
| `zig/` | Zig hot path. `zig/ffi` is the Rust link crate `skye-zig`. |
| `policy/` | Authority, Landlock, dependency rule, `desk-live.yaml`. `desk-vault.sops.yaml` stays encrypted. |
| `scripts/` | The shell steps in this runbook. |
| `skye-arr-main/.agents/skills/` | Evidence package and Record Domain package. Reference, not the operator path. |
| `.verification/` | Claim ledgers. Not a dump of logs or keys. |
| `.github/workflows/` | `build.yml`, `security-gates.yml`, `landlock-lanes.yml`, `secret-scan.yml`, `codeql.yml`, `mutants.yml`, `scorecard.yml`, `release.yml`. Another `landlock-lanes.yml` lives under `skye-arr-main/.github/workflows/`. |

Crates (49). Most manifests have no `description`. The one-line notes are from the manifests that have one, or from the directory's job.

| Crate | Path | Job |
| --- | --- | --- |
| `domain-foundation` | `domains/foundation` | Shared identity, hot-path buffer, running mean |
| `domain-market` | `domains/market` | Regime and short trend |
| `domain-advisory` | `domains/advisory` | Signals, two-model agent, inference routing |
| `domain-risk` | `domains/risk` | Drawdown, leverage, buffer, halt inputs |
| `domain-capital` | `domains/capital` | Book and the opt-in live runner |
| `domain-execution` | `domains/execution` | Posture, hops, fees, session cast |
| `domain-safety` | `domains/safety` | Stop rules and the gate that can hand a decision to a person |
| `domain-sensory` | `domains/sensory` | Journal-then-sign decisions, no chain calls |
| `domain-observe` | `domains/observe` | Audit, replay, dashboard |
| `domain-gateway` | `domains/gateway` | API in front of missions and backtests |
| `domain-mission` | `domains/mission` | Mission body |
| `port-driving` | `ports/driving` | Driving port |
| `port-chain` | `ports/chain` | Chain contract, no sockets |
| `port-journal` | `ports/journal` | Journal contract |
| `port-safety` | `ports/safety` | Safety port |
| `port-model` | `ports/model` | Model port. `untrusted_reason` refuses secret-shaped text |
| `port-bot` | `ports/bot` | Bot port |
| `port-sensory` | `ports/sensory` | Sensory port |
| `port-signer` | `ports/signer` | Signer port for the opt-in runner |
| `port-price` | `ports/price` | Price port |
| `port-bundle` | `ports/bundle` | Bundle port |
| `chain-adapters` | `adapters/chain` | Bitcoin transactions, Ethereum broadcast, priority lane |
| `adapter-ethereum` | `adapters/ethereum` | Identity and fee estimates |
| `adapter-solana` | `adapters/solana` | Broadcast, bundles, shred ingest |
| `adapter-utxo` | `adapters/utxo` | UTXO routing |
| `adapter-monero` | `adapters/monero` | Monero adapter |
| `adapter-sdk` | `adapters/sdk` | Typed lane (Alloy, Solana RPC, Bitcoin Core types) |
| `adapter-rpc` | `adapters/rpc` | Endpoint selection |
| `adapter-jsonrpc` | `adapters/jsonrpc` | HTTP JSON-RPC client |
| `adapter-integrity` | `adapters/integrity` | Tree watcher and the trading Landlock lane |
| `landlock-abi` | `adapters/integrity/landlock-abi` | One syscall: the ABI probe |
| `signal-lane` | `adapters/integrity/signal-lane` | SIGSYS, signalfd, fcntl SIGIO |
| `adapter-hsm` | `adapters/hsm` | PKCS#11 for `hsm://desk/signer`. Keys stay on the token |
| `hsm-tuners` | `adapters/hsm/tuners` | Flag list and spoken commands |
| `adapter-signer` | `adapters/signer` | Software Ed25519, sealed at rest. Not the watchdog key |
| `adapter-price` | `adapters/price` | Fixture price feed. Not a vendor |
| `adapter-model` | `adapters/model` | Model call site |
| `adapter-observe` | `adapters/observe` | Operator facades and the post-quantum check |
| `adapter-sensory` | `adapters/sensory` | Exchange client and dual-signed sensory records |
| `adapter-gather` | `adapters/gather` | Paced public market lines |
| `adapter-bundle` | `adapters/bundle` | Bundle adapter |
| `skye` | `bins/skye` | The three binaries |
| `integrity` | `bins/integrity` | Watchdog process |
| `mission` | `bins/mission` | Mission process edge |
| `sandbox-exec` | `bins/sandbox-exec` | Seccomp sandbox |
| `probe` | `bins/probe` | Probe binary |
| `cross-arb` | `bins/cross-arb` | Whirlpool spread and the signet settlement tag |
| `skye-zig` | `zig/ffi` | Rust link to the Zig library |
| `skyear-fuzz` | `fuzz` | Fuzz targets |

Finding a single behavior is still the table in the README under "Finding a piece". That table is a map. It is not a claim that the behavior is proven.

## Harness

Two ledgers. Do not merge them.

`.verification/cli-ledger.md` is the three-binary split. Several rows are marked `TESTED` against logs that are **not in the clone**. Those logs were removed because they carried test and watchdog output. The SHA-256 strings in that file cannot be recomputed from this tree. Treat those rows as historical until you run the named test again and hash the new log. Do not put the new log in git if it contains a host path, a key id, or a passphrase prompt. `skye-trade-vs-ray-trade` is `UNVERIFIED` because the HSM token is not open. That matched the failure re-measured above.

`.verification/record-domain-ledger.md` is the Record Domain register. Every row is `UNVERIFIED` and the artifact cells are still placeholders. The `## Baseline` paragraph is the only checkout SHA in the packages. It names this master commit. An older SHA, `6e283f0fdfa710388109e8a0af9fad83cd925d29`, is not an ancestor of this master. Do not cite it as the tree you have.

Session state while any required child is open: `WORKING`. `DONE` is not a valid answer to an open child. Halt promotion of that branch and keep going on work that is not blocked.

The bundled selftest proves its own Python and Zig oracles (chain, tamper, orphan tail, locked views, English AST, no socket in the historical path, claim-ledger column count, Zig frame). It does not prove ZFS holds, Landlock, HSM custody, or a live landing. MCP was skipped here.

The checker is `skye-arr-main/.agents/skills/skye-record-domain/scripts/check_claim_ledger.py`. Steps above run from `skye-arr-main/`, so the Record Domain ledger is one directory up:

```sh
python3 .agents/skills/skye-record-domain/scripts/check_claim_ledger.py ../.verification/record-domain-ledger.md
```

That command is expected to fail while the artifact cells are still `<sha256-after-run>`. A failing checker is not a closed claim. `../.verification/cli-ledger.md` is a different table. Do not pass it to this checker.

## Security sweep on this pass

Looked for committed private keys and token-shaped strings in source. The hits are assertions that those strings are refused or absent (`port-model`, `adapter-jsonrpc`, `domain-execution`). The only `*.pub` in the tree is the watchdog fixture `adapters/integrity/testdata/public.pub`. No `*.key`, `.env`, or `*.pem` is tracked. `policy/desk-vault.sops.yaml` is still encrypted. Leave it that way.

Not run here, and not claimed: `cargo audit`, `cargo deny`, `cargo vet`, CodeQL, gitleaks, scorecard. Those jobs are in `.github/workflows/`. A green `cargo vet` job means every registry crate has a waiver or an audit entry. It does not mean a person read the crate. See `SECURITY.md` and `docs/adr/0005-supply-chain-audit-plan.md`.

`scripts/tri-leg-dry-run.sh` used to export `SKYE_SIGNER_PASSPHRASE=desk-pass` and call `--usdc-quote`. Both are gone. A default passphrase in a script is not a seal.

## What is still missing, and the fix

| Gap | Why it matters | Fix |
| --- | --- | --- |
| Landlock `ENOSYS` on a 6.12 kernel | Keygen, baseline, check, watch, and the confined desk refuse to run unprotected. Exit 3 is the correct refusal. | Boot a kernel with `CONFIG_SECURITY_LANDLOCK` and ABI at least 6. Re-run `landlock-selftest --lane enforce`. Expect exit 0, `restrict_self: 0`, and the canaries in `.github/workflows/landlock-lanes.yml`. Then keygen. |
| HSM token closed | `skye trade` cannot be shown to broadcast, and `ray trade` must still never sign. The closed token is the current evidence. | Open a token only on the host that holds it. Do not weaken the test. Until then the ledger row stays `UNVERIFIED`. |
| `strace` absent | The no-socket test cannot see connect syscalls. | Install `strace` and re-run `skyeray_subcommands_do_not_open_a_socket`. |
| CLI ledger logs absent | A clone cannot re-hash the old `TESTED` rows. | Re-run. Store the new digest in the ledger only if the log has no secret. Do not restore the deleted files. |
| Record Domain rows | Placeholders are not proof. ZFS, owner decrypt on a real key, and no-dial under strace are the actual claims. | Run the command named in the row on a host that has the tool. Replace `<sha256-after-run>` with the real digest. Parent stays `UNVERIFIED` until each child is at least `TESTED`. |
| `cargo audit` / `deny` / `vet` not run on this host | Supply-chain job in CI is the evidence, and this pass did not reproduce it. | Install the three tools and run step 9. Record the advisory database date. |
| Baseline SHA that is not on this master | Readers were pointed at a commit this history does not contain. | The ledger baseline now names `4de15f94b507fbe7ca63897381ed97fd6974c274`. Re-check any version-specific sentence before editing. |

## Do not commit

Watchdog `*.key`, passphrases, `SKYE_PKCS11_PIN`, owner signatures, decrypted sops output, `/tmp` key directories, or logs from a live journal. `.verification/artifacts/` is for hashes you have already decided are safe to publish. Empty is acceptable. A sensitive log is not.
