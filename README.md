# SkyeAR

> **Safety-first, open-source crypto research desk — written in Rust. Posture: no-argument skye exits 0 after an in-memory pass. It does not open a venue. SHA-256 on a stored desk artifact is the digest; Ed25519 + ML-DSA-65 over that digest is the boot signature. --dry-run and --live are a separate command and are Landlock-confined. Their safety check is the compound gate, not an allow stub. Live RPC is https:// only. A remote model download is kept only when the pinned https source and every SHA-256 match. A self-test is not an operator baseline. ADRs 0001–0018 are accepted. The HSM token is unopened.**

> [!WARNING]
> SkyeAR is experimental research software. Crypto markets are volatile, venues fail, and automated systems misbehave. **The no-argument process is not a connected trading desk.** With no arguments, `skye` boots in-memory Solana, Bitcoin, and Ethereum factories, binds the five desk roles, runs one safety-pipeline pass, and exits 0. Those adapters refuse broadcast and execute. No role can send. `skye --dry-run` and `skye --live` are a separate runner: dry-run signs and does not send; live can submit one already-signed payload only after `SKYE_LIVE_CONFIRM=yes`, an `https://` RPC URL, a Landlock ruleset that fully enforces, and a remote identity that is Ethereum mainnet or Sepolia, Bitcoin mainnet or signet, or Solana mainnet-beta or devnet. An unknown chain is refused. The default pathway is mainnet in `skye-arr-main/policy/desk-vault.sops.yaml` (signer `hsm`, token unopened). When `SKYE_RPC_URL` is unset, `--live` uses the first dialable mainnet origin in that vault. Reads, when `SKYE_READ_URLS` lists enough providers, use a per-chain check (Ethereum quorum, Bitcoin disjoint providers, Solana health and slot lag). They do not share one indexer-majority rule. `mission` exits 2 unless it is a dry run with a manifest and a public key, and even then it only verifies and journals. Nothing here is financial, investment, or legal advice. You are responsible for your own keys, configuration, and compliance.

> [!IMPORTANT]
> **This tree is unfinished. Not everything is wired up.** The no-argument desk is an in-memory pass. Model providers and venue transports are still ports. A software signer, a fixture price feed, and a minimal Ethereum JSON-RPC client exist for `skye --dry-run` and `skye --live` only. They are not a production venue, a price vendor, or an HSM. Verify every command, path, exit code, and default against the tree you actually have, and do not assume this repository is accurate for any tree other than the one it ships with. See [What is not implemented as a running desk](#what-is-not-implemented-as-a-running-desk) for the per-gate breakdown.

---

## Contents

- [What is SkyeAR?](#what-is-skyear)
- [Status at a glance](#status-at-a-glance)
- [Typed lane](#typed-lane)
- [Closed in this pass](#closed-in-this-pass)
- [What is not implemented as a running desk](#what-is-not-implemented-as-a-running-desk)
- [Why SkyeAR?](#why-skyear)
- [Key features](#key-features)
- [Architecture](#architecture)
- [Safety model](#safety-model)
- [Getting started](#getting-started)
- [Watching the tree](#watching-the-tree)
- [Repository layout](#repository-layout)
- [Configuration](#configuration)
- [Contributing](#contributing)
- [Security](#security)
- [License](#license)
- [Disclaimer](#disclaimer)

---

## What is SkyeAR?

SkyeAR is a Rust workspace split into `domains/`, `ports/`, `adapters/`, and `bins/`. The domains hold the trading logic; the ports are the contracts; the adapters are the outside world. `adapter-sdk` is the typed lane (Alloy, `alloy-contract`, Solana `RpcClient` 4.4.2, Bitcoin Core types). `ChainRpc` selects that lane or a non-dialing auxiliary ticket. A domain crate cannot depend on an adapter.

Three rules run through the tree. Advisory modules propose. Risk constrains. Safety authorizes. A chain adapter runs only a plan that safety has already accepted, and the signer is the only place a key is supposed to live. When a check cannot complete, the desk stops or asks a person — it does not guess.

Two of the three binaries now run a closed check. `skye` with no arguments boots in-memory Solana, Bitcoin, and Ethereum factories, binds the five desk roles (Assess, Pattern, Reflect, Adaptive, Custom), runs one `safety_pipeline::execute` pass, signs the stored SHA-256 digest with Ed25519 + ML-DSA-65, and exits 0. The same boot calls Welford, one state-space tick, core MCP consciousness assess, a dry-run red-team signal, one evolution cycle that must not apply a parameter, and one flat emotion update. `send_transaction` and `execute` on those adapters still refuse, and `wire(None, …)` still refuses, so that path broadcasts nothing. The roles emit typed artifacts through `adapters/model/src/desk.rs`. They do not chat, and none of them is the source of truth. Free text is refused by `port_model::untrusted_reason` before a model is called and before an artifact is stored. The charter is in [skye-arr-main/docs/desk-roles.md](skye-arr-main/docs/desk-roles.md). The CWE and dead-code triage is in [skye-arr-main/docs/posture-triage.md](skye-arr-main/docs/posture-triage.md). `mission` runs only with `--dry-run`, `--manifest`, and `--public-key`: it verifies an Ed25519 + ML-DSA-65 manifest, journals, and returns. Any other mode is exit 2. It does not open a sandbox or a chain client. `codebase-watchdog` records and checks a dual-signed tree.

`skye --dry-run` and `skye --live` do not run that boot. They open a signer (`SKYE_SIGNER_BACKEND=software`, `kms`, `hsm`, or `auto`), confine the process on the trading Landlock lane, and run `run_plan` for one fixed plan id (`desk-plan`). Software keys are sealed files, mode `0600` in a `0700` directory. The KMS backend signs through an HTTP sidecar and never holds the private key. `hsm` is a separate backend: it accepts only `hsm://desk/signer` and refuses because this process has no PKCS#11 session and the token is unopened. `auto` uses the sidecar when the three `SKYE_KMS_*` variables are set, and falls back to software only when that config is absent. A rejected sidecar config does not fall back. The command runs the compound gate: two different approvers, a tagged price, and a notional cap. An evaluator error fails closed. A fixture price is refused on `--live`. Dry-run signs the plan id under the domain `skye-arr/trading/v1` and does not broadcast. Live does the same and then, only when `SKYE_LIVE_CONFIRM=yes`, sends `SKYE_RAW_TX_HEX` over rustls to `SKYE_RPC_URL` (`https://` only) on `SKYE_CHAIN` (`ethereum`, `bitcoin`, or `solana`). `skye --arb-live` signs a clear tri-leg plan and then uses that same live runner. Solana `sendTransaction` is submitted with `encoding` set to `base64`. The same bytes are retried on that one provider. A circuit breaker opens after three failures. If `SKYE_READ_URLS` is set, Ethereum wants three providers and errors when they disagree, Bitcoin wants two administratively disjoint domains (`SKYE_ADMIN_DOMAINS`), and Solana admits peers by genesis, health, and a 64-slot lag. Ordinals majority, when used, is semantic indexer agreement and is not Bitcoin consensus. If the kernel cannot fully enforce Landlock, both commands exit and do not trade. `run_verified_model` runs a local manifest-checked model through `sandbox-exec` (seccomp allowlist plus resource limits). A download from the pinned `https://` source is written only after every file SHA-256 matches. `ordinance.c` is compiled by `sandbox-exec --compile` on that verified tree. Model output stays untrusted text. See [skye-arr-main/docs/adr/0017-sandboxed-model-adapter.md](skye-arr-main/docs/adr/0017-sandboxed-model-adapter.md) and [skye-arr-main/docs/incidents/2026-12-14-remote-bundle-import.md](skye-arr-main/docs/incidents/2026-12-14-remote-bundle-import.md).

---

## Status at a glance

Research prototype. Crates are publish = false. Three of the five rows are intentionally incomplete; the verdict column says which. ADRs 0001–0018 are accepted. ADR 0001 is Option A: the hand-rolled rustls HTTP/1.1 client in `adapters/jsonrpc`. ADR 0005 keeps `cargo vet` waivers as waivers; they are not audits. ADR 0006 keeps CI on the mock e2e tier. ADR 0013 keeps the live Bot connector closed while `bot_account_id` is empty and `enterprise_audit_enabled` is false. ADR 0017 is the hash-checked download path. Default CI does not dial a venue and does not dial the model source. Provenance on a tagged build is SLSA Build L2 (Sigstore keyless). It is not L3. The sandbox claim is the process layer only. The default pathway is mainnet in `skye-arr-main/policy/desk-vault.sops.yaml`. The HSM token is unopened. No-argument `skye` still does not broadcast.


<table>
  <thead>
    <tr><th>Component</th><th>What it does today</th><th>Verdict</th></tr>
  </thead>
  <tbody>
    <tr>
      <td><strong>Workspace</strong></td>
      <td>Compiles the workspace members with <code>cargo build --release</code>. Tests pass with <code>cargo test</code>.</td>
      <td>Ready to read.</td>
    </tr>
    <tr>
      <td><strong><code>skye</code> — the desk</strong></td>
      <td>Boots three in-memory chains, binds the five roles, runs one safety-pipeline pass, hybrid-signs the quality-report digest, runs the historical math and MCP facades in memory, and exits 0. Broadcast and execute stay refused. No role can send. The backtest cycle does not apply a parameter. <code>--dry-run</code> and <code>--live</code> are a different command and are not this row.</td>
      <td>Not a live desk.</td>
    </tr>
    <tr>
      <td><strong><code>mission</code> — the agent</strong></td>
      <td><code>--dry-run</code> with <code>--manifest</code> and <code>--public-key</code> verifies Ed25519 + ML-DSA-65, journals, and returns. Any other invocation exits 2 before a sandbox or a chain client.</td>
      <td>Dry run only.</td>
    </tr>
    <tr>
      <td><strong><code>codebase-watchdog</code></strong></td>
      <td>Runs <code>keygen</code>, <code>trap</code>, <code>baseline</code>, <code>check</code>, <code>watch</code>.</td>
      <td>Usable today.</td>
    </tr>
    <tr>
      <td><strong>Live order routing</strong></td>
      <td>Off on the no-argument desk. <code>skye --live</code> can submit one caller-supplied raw transaction on Ethereum mainnet or Sepolia, Bitcoin mainnet or signet, or Solana mainnet-beta or devnet when <code>SKYE_LIVE_CONFIRM=yes</code>, the signer and journal directories are set, the URL is an <code>https://</code> vault origin (or <code>SKYE_RPC_URL</code>), <code>SKYE_RAW_TX_HEX</code> is set, and the trading Landlock lane fully enforces. An unknown chain is refused. The default URL comes from <code>policy/desk-vault.sops.yaml</code>. The signer pathway is <code>hsm</code> and the token is unopened. <code>--dry-run</code> signs and does not send. Risk and safety on this path are the compound gate: two different approvers, a tagged price, a notional cap, a 10% all-in profit gate, and a frozen decision hash. An evaluator error fails closed. The three recorded testnet spends are in <code>skye-arr-main/docs/work/testnet-observation.toml</code>.</td>
      <td>Explicit opt-in. Not the closed desk. Default network is mainnet. HSM token unopened.</td>
    </tr>
  </tbody>
</table>

A binary that builds is not a live venue. No-argument `skye` exits 0 after one closed pass and does not broadcast. `mission` exits 2 unless the dry-run files are present. `skye --live` is not implied by that exit 0.

## Typed lane

`skye --usdc-quote` prints one JSON-RPC `eth_call` for 1000 USDC on Sepolia (`chain_id` 11155111, atomic `1000000000`) against Circle's contract `0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238`. The calldata is `balanceOf(address(0))`, built with `alloy-contract`. It is a read. `broadcast` is 0. `encode_usdc_approval` builds `approve` calldata and `broadcast_usdc_approval` refuses it. USDC on Base and Aptos stays one `Lane::UsdcBaseAptos` variant and is quote-only.

`skye --ata-balance` prints the SPL associated-token account for devnet or mainnet-beta USDC and the method `getTokenAccountBalance`. It does not dial. Solana's client import is `solana_rpc_client::rpc_client::RpcClient` at 4.4.2. Bitcoin Core auth is `Auth::None` for signet and mainnet: no cookie file and no socket. A known mainnet identity read may dial. Send methods stay refused on that helper.

`poll` routes `ChainRpc::Official` through `Provider::send` and `ChainRpc::Auxiliary` to a ticket that does not post and does not send. `POST /api/usdc/quote` on `skyear_api` requires the operator grant and returns those integers. `POST /mcp` lists tools and refuses `sign_ticket`. `submit_insight` returns `armed=false`. The Grok Bot policy is `skye-arr-main/policy/grok-bot.yaml`; `skye_bot` will not call a tool that file does not list. `bot_account_id` is empty and `enterprise_audit_enabled` is false, so `live_connector_allowed` is false. `SKYE_SIGNER_BACKEND` is `software`, `kms`, `hsm`, or `auto`. `kms` and `auto` with the three `SKYE_KMS_*` variables use the HTTP sidecar. `hsm` accepts only `hsm://desk/signer` and refuses while the token is unopened. `auto` falls back to software only when no sidecar config was supplied. A rejected sidecar config does not fall back. Live mode also requires `SKYE_OWNER_SIG` (hex, at least 32 bytes) and a journal credit that matches the funded notional. A frozen reconciliation does not broadcast.

---

## Closed in this pass

These checks are in the tree. They do not turn the closed pass into live order routing. `skye` with no arguments still exits 0 only after that closed pass. `mission` still exits 2 unless the dry-run files are present.

**The opt-in runner is not this closed pass.** [live_capital.rs](skye-arr-main/domains/capital/src/live_capital.rs) signs through `port_signer` and calls its chain executor only in `ExecutionMode::Live`. [trading_sandbox.rs](skye-arr-main/adapters/integrity/src/trading_sandbox.rs) is the Landlock lane for `--dry-run` and `--live`. The no-argument process does not call either. It does call [operator_sandbox.rs](skye-arr-main/adapters/integrity/src/operator_sandbox.rs) for a read-only ruleset, and it continues only when Landlock returns `ENOSYS`. The software key is Ed25519, sealed with Argon2id and XChaCha20-Poly1305, and zeroized on rotate and destroy. It is not the watchdog's Ed25519 + ML-DSA-65 key.

**Role output is a bound artifact.** [model_path.rs](skye-arr-main/domains/execution/src/model_path.rs) records temperature 0, a seed, usage, and `structured_outputs`. A refusal carries `schema_id` and `error_path`. [feedback.rs](skye-arr-main/domains/execution/src/feedback.rs) holds a proposal unless the evidence list includes the held-out evaluation hash. The model does not apply the delta.

**Bitcoin does not send without a durable intent.** [Bitcoinchainadapter.rs](skye-arr-main/adapters/chain/src/Bitcoinchainadapter.rs) broadcasts only with a `JournaledBroadcast` token from `commit_intent` or `reconcile`. `execute_raw`, `execute_psbt`, and the HTLC lock, redeem, and refund paths all use it. A retry after a lost journal acknowledgement does not append a second intent and does not send twice. A selector error returns before any RPC send, including the fallback client.

**Solana does not fall back into a send.** [SolanaChainAdapter.rs](skye-arr-main/adapters/solana/src/SolanaChainAdapter.rs) treats selector failure as abort. The fallback client is not a send path.

**Every API route says whether it needs the operator grant.** [skyear_api.rs](skye-arr-main/domains/gateway/src/skyear_api.rs) parses the method and path into `ApiRoute`, then `route_requires_operator` matches every variant. There is no wildcard. An unknown path is 404. A new handler does not compile until it is marked operator or not.

**Reflector reasons are untrusted text.** [reflector.rs](skye-arr-main/domains/advisory/src/reflector.rs) normalizes a gate reason and keeps it only if it is `gas_fee_too_high` or `unknown`. Any other shape becomes `untrusted`. The proposal text never includes the raw reason.

**An approved `EXECUTE:` section is not a shell.** [dual_persona_agent.rs](skye-arr-main/domains/advisory/src/dual_persona_agent.rs) journals `shell_refused` and returns an error. Model output is not passed to a command.

**A sensory hybrid seal is a token, not a flag the caller sets.** [domains/sensory](skye-arr-main/domains/sensory/src/lib.rs) sets `dual_signed` only with `VerifiedHybrid`. The only constructor calls `verify`.

**The watchdog chain is append-only, and the descriptors are opened first.** [watchdog.rs](skye-arr-main/adapters/integrity/src/watchdog.rs) re-reads `FS_APPEND_FL` before it loads a tip, and `check_once` and every `watch` pass fail closed if that flag is gone. `<root>/.quarantine` and the root baseline files are not in the signed map.

Poisoned mutexes on status and flush paths recover with `into_inner` instead of panicking. That recovers the lock. It does not claim the data is uncorrupted.

---

### The desk boots a closed pass

`bins/skye` calls `memory::boot` after `lineage`. That loads in-memory Solana, Bitcoin, and Ethereum factories, refuses `send_transaction` and `execute` on them, runs `safety_pipeline::execute` once, binds the five roles, stores one quality report, and hybrid-signs that report's SHA-256 digest. `lineage` runs the historical bootstrap, registry, and integration manager, then Welford, one state-space tick, core MCP, a dry-run red-team pass, one evolution cycle, and one flat emotion update. `wire(None, …)` still returns `None`. A refused composition is not the path `main` takes. SHA-256 alone is the digest. Authenticity of that digest at boot is Ed25519 + ML-DSA-65. The Solana correlation anchor is still FNV-1a and is not that signature.

---

## The mission CLI dry-runs, or it exits 2

`bins/mission` always enters `dry_run::run`. Missing `--dry-run`, `--manifest`, or `--public-key` is exit 2, before a sandbox or a chain client. With all three, the hybrid signature over `codebase-watchdog/baseline/v2` is verified, the run journals, and it returns.

---

## Why SkyeAR?
>
The claim is not that SkyeAR is a safe trading desk today. The claim is that its halt conditions are written down, typed, and testable — a plan only safety can mint, a gate that returns human review on its own failure, a dependency graph that prevents a domain from reaching the chain. Those are things you can write a test against. A hidden halt can only be discovered by being burned by it.

---

## Safety model

The intended order of operations is fixed. A later step never runs if an earlier step fails.

**Step 1 — Collect.** Market and venue data come in through injected ports. The typed lane (`ChainRpc`) can name an official client or refuse an auxiliary send. No adapter is bundled into a domain.

**Step 2 — Analyze.** Market and advisory analysis run. Advisory modules produce a proposal. They do not execute.

**Step 3 — Risk.** Risk and exposure limits are applied. The code default in `RiskPolicy` is a 20% global drawdown (`200_000` ppm) and 60% exposure per area (`600_000` ppm). Those are struct defaults, not a config file.

**Step 4 — Integrity.** Integrity and security checks run. A proposal is not offered to risk while the integrity port reports a bad signature, a path difference, or a touched decoy. Both Ed25519 and ML-DSA-65 must verify.

**Step 5 — Safety gate.** The compound safety gate returns one of three actions: *continue*, *throttle*, or *human review*. Evaluation failure maps to *human review*, never to *continue*.

**Step 6 — Chain.** A chain adapter runs only a plan that safety has already accepted. The signer is the only place secrets for that path are supposed to live.


## Architecture

Data enters through ports, passes through four domain layers in order, and leaves only as a plan that safety has already authorized. A failure at any layer stops the chain of custody; nothing downstream runs on an upstream error.

<table>
  <thead>
    <tr><th>Stage</th><th>What it does</th><th>What it produces</th><th>If it fails</th></tr>
  </thead>
  <tbody>
    <tr>
      <td><strong>Ports</strong></td>
      <td>Market data and external signals. Contracts only; no vendor is bundled.</td>
      <td>Snapshots and proposals from outside the tree.</td>
      <td>Nothing enters. The desk has no data to act on.</td>
    </tr>
    <tr>
      <td><strong>Market</strong></td>
      <td>Regime detection and the short trend beside it.</td>
      <td>A regime and trend classification.</td>
      <td>Advisory has no context to condition on.</td>
    </tr>
    <tr>
      <td><strong>Advisory</strong></td>
      <td>Signals, sentiment, and the two-model agent. One model proposes; the other checks it.</td>
      <td>A proposal. Never an executable plan.</td>
      <td>An observer reject discards the command.</td>
    </tr>
    <tr>
      <td><strong>Risk</strong></td>
      <td>Drawdown, exposure, leverage, asset quality, wallet reputation.</td>
      <td>Allow, constrain, or refuse.</td>
      <td>A refusal halts new work; the halt is journaled.</td>
    </tr>
    <tr>
      <td><strong>Safety</strong></td>
      <td>Signed-tree check, import boundaries, the halt, and the compound gate.</td>
      <td><em>Continue</em>, <em>throttle</em>, or <em>human review</em>.</td>
      <td>Evaluation failure maps to human review, not continue.</td>
    </tr>
    <tr>
      <td><strong>Chain adapter</strong></td>
      <td>Runs a plan. The signer is the only place a key is supposed to live.</td>
      <td>A broadcast transaction.</td>
      <td>Nothing is broadcast on the no-argument desk. A raw proposal has no path through this adapter. <code>skye --live</code> does not use it; that command calls <code>eth_sendRawTransaction</code> on a raw hex the operator supplied.</td>
    </tr>
  </tbody>
</table>

**Authority**, from [policy/authority.md](skye-arr-main/policy/authority.md): *advisory modules propose, risk constrains, safety authorizes.* That file does not order a journal write relative to a chain call; the sensory layer does. The journal append must succeed, then the dual-signed record, before an outcome may be offered onward. See [policy/sensory.md](skye-arr-main/policy/sensory.md).

**Dependency rule**, documented in [policy/dependency.md](skye-arr-main/policy/dependency.md): a domain crate does not depend on an adapter. Landlock is named only by `adapters/integrity`. `bins/mission` calls `domain-mission`. No-argument `bins/skye` calls `domain-safety::safety_pipeline` and constructs adapters. `--dry-run` and `--live` also call `domain-capital`. The workflows in this tree are [.github/workflows/codeql.yml](.github/workflows/codeql.yml), [.github/workflows/security-gates.yml](.github/workflows/security-gates.yml), and [skye-arr-main/.github/workflows/landlock-lanes.yml](skye-arr-main/.github/workflows/landlock-lanes.yml). There is no `boundaries.yml`.

The workspace manifest lists 39 members under `domains/*`, `ports/*`, `adapters/*` (including `adapters/integrity/landlock-abi` and `adapters/integrity/signal-lane`), and `bins/{skye,integrity,mission}`. The manifest enforces `unsafe_code = "forbid"` workspace-wide. `skye-arr-main/fuzz` is a separate Cargo workspace so `cargo test` does not build libfuzzer.

---

### What is not a live desk

The rows below are the no-argument boot, the five roles, mission, the seal self-test, and the process sandbox. None of them gained a broadcast switch. The operating send is `skye --live`, `skye --arb-live`, and `skye --run` when `SKYE_LIVE_CONFIRM=yes`. It accepts Ethereum mainnet or Sepolia, Bitcoin mainnet or signet, and Solana mainnet-beta or devnet, and it still exits if Landlock cannot fully enforce.

<table>
  <thead>
    <tr><th>Piece</th><th>Where it lives</th><th>What the binary does today</th><th>Why it is not live</th></tr>
  </thead>
  <tbody>
    <tr>
      <td><strong>Chain transports</strong></td>
      <td><code>bins/skye</code></td>
      <td>In-memory factories run one authorized pass and exit 0.</td>
      <td><code>send_transaction</code> and <code>execute</code> refuse. No role is given a send.</td>
    </tr>
    <tr>
      <td><strong>Five roles</strong></td>
      <td><code>adapters/model/src/desk.rs</code></td>
      <td>Boot stores one quality report and refuses live capital.</td>
      <td>Artifacts are committed and held. They are not orders. See <a href="skye-arr-main/docs/desk-roles.md">desk-roles.md</a>.</td>
    </tr>
    <tr>
      <td><strong>Mission</strong></td>
      <td><code>bins/mission</code></td>
      <td>Dry run with a dual-signed manifest journals and returns. Anything else exits 2.</td>
      <td>No sandbox and no chain client on that path.</td>
    </tr>
    <tr>
      <td><strong>Post-quantum seal</strong></td>
      <td><code>adapters/integrity</code> and the mission dry run</td>
      <td>Ed25519 + ML-DSA-65 over <code>codebase-watchdog/baseline/v2</code>.</td>
      <td><code>core_pq_adapter</code> verifies Ed25519 + ML-DSA-65 seals. <code>skye</code> runs that check as a self-test through the historical bootstrap and does not start the dashboard. A self-test is not an operator baseline. The desk digest is SHA-256, then the same hybrid scheme over those 32 bytes (<code>sign_sha256_hybrid</code>).</td>
    </tr>
    <tr>
      <td><strong>Landlock + seccomp</strong></td>
      <td><code>adapters/integrity</code></td>
      <td>Active for <code>check</code> and <code>watch</code>, for <code>keygen</code>, <code>trap</code>, and <code>baseline</code>, for the no-argument desk, and for <code>skye --dry-run</code>, <code>--live</code>, and <code>--confine-self-test</code>.</td>
      <td>The no-argument desk uses a read-only ruleset for its own binary. A kernel that returns <code>ENOSYS</code> lets that closed pass continue. <code>keygen</code>, <code>trap</code>, and <code>baseline</code> confine to the directory the operator named and refuse when Landlock is missing. A trading command exits if the kernel cannot enforce the ruleset. <code>check</code> re-reads <code>FS_APPEND_FL</code> before it loads a tip.</td>
    </tr>
  </tbody>
</table>

There is no switch on the no-argument desk that turns broadcast on. `skye --live` is a separate command. A successful build does not select it, and it does not run unconfined.

---

## What is not implemented as a running desk

Implemented in this tree, and not left as an open proxy or encoding gap:

- HTTPS origins used by the live RPC path go through `canonical_https_origin`: parse, reject userinfo, path, query, fragment, backslash, and encoded traversal, re-encode a lowercase host and a canonical port, then parse that string again. The second parse must equal the first. `HTTPS://Example.COM:0443` becomes `https://example.com:443`.
- JSON-RPC transport failures do not copy `std::io::Error` text into the error. `closed_error_text` maps every `Unavailable` value to the static word `unavailable` (CWE-209).
- Ticket signing preimages are RFC 8785 JCS with sorted keys. `ticket_jcs` of the same fields is byte-identical on a second call.

The recorded cycle is [skye-arr-main/docs/work/testnet-observation.toml](skye-arr-main/docs/work/testnet-observation.toml). `ADR_0010_SIGNED` and `TESTNET_CYCLE_RECORDED` are true. The Sepolia spend has a success receipt. The devnet spend is finalized. The signet spend was included in signet block 335607. That was one confirmation when the block was observed, so the file does not claim 6 confirmations. No hash was invented. No private key is in the file.

The no-argument desk still does not broadcast. There is no switch on that process that turns a send on. `skye --live` is the operating send. It still requires `SKYE_LIVE_CONFIRM=yes`, an `https://` URL, and a fully enforced trading Landlock lane. Before the bytes go out, `guarded_broadcast` reads the remote identity and accepts Ethereum mainnet or Sepolia, Bitcoin mainnet or signet, and Solana mainnet-beta or devnet. An unknown chain is refused. The default pathway is `policy/desk-vault.sops.yaml`: mainnet, signer `hsm`, token unopened. Public calls stay inside the vault rate budget. The five roles still cannot send.


The link in the banner points here. These are gaps, not hidden modes. A fork that adds a transport is outside what this tree guarantees.

| Gap | What the tree actually does |
|---|---|
| Live chain send | No-argument `skye` boots in-memory factories, runs one safety pass, and exits 0. `send_transaction` and `execute` on those factories return an error. `DeskEvent::LiveCapital` returns `broadcast_refused` even after two control votes store a `CapitalTicket`. `skye --live` is the operating send. It submits one caller-supplied raw transaction over rustls (`https://` only) after `SKYE_LIVE_CONFIRM=yes`, the trading Landlock lane, a known-network identity check (mainnet or the recorded test networks), the vault rate budget, a net profit of at least 10% over all-in cost, and `SKYE_DECISION` equal to `SKYE_OBSERVED`. An unknown chain is refused. `skye --session` scouts for 60–480 seconds and does not broadcast. Ethereum and Bitcoin reads, when configured, error on disagreement instead of serving a silent majority. |
| Runner and transports | The no-argument desk still exits after one closed pass. It does not stay up and it does not take a price vendor. `--dry-run` reads a fixture quote from `adapters/price` and does not send. `--live` runs one authorized plan and then submits through `adapters/jsonrpc` (`HttpsEndpoint`, circuit breaker, idempotent retry of the same bytes, known-network identity check). That is one operating send, not a resident production venue. `run_verified_model` runs a hash-checked bundle. A download keeps a file only when the pinned `https://` source and the SHA-256 match. `sandbox-exec --compile` builds `ordinance.c` on that verified tree. Default CI does not dial the source. |
| Signer | Ed25519 + ML-DSA-65 verify lives in `adapters/integrity` and is what the closed boot uses on the desk digest. `adapters/signer` is a separate software Ed25519 key for `--dry-run` and `--live`, sealed with Argon2id and XChaCha20-Poly1305 and zeroized on rotate and destroy. `SKYE_SIGNER_BACKEND=kms` is the HTTP sidecar and does not hold the private key. `hsm` is not that sidecar: it accepts only `hsm://desk/signer` and refuses because the token is unopened. `auto` uses the sidecar when the three `SKYE_KMS_*` variables are set, and falls back to software only when that config is absent. A rejected sidecar config does not fall back. `aws-sdk-kms` is not a dependency. Live also requires `SKYE_OWNER_SIG` and a journal that reconciles. There is no PKCS#11 module in this process. Do not put a live key in this repository. |
| Sandbox of the desk | Landlock and seccomp run on `codebase-watchdog` `check` and `watch`. `keygen`, `trap`, and `baseline` call `operator_sandbox::confine_operator` and refuse if Landlock is missing. The no-argument `skye` process calls `confine_desk` and continues only when the kernel returns `ENOSYS`. `--dry-run`, `--live`, and `--confine-self-test` call `trading_sandbox::confine_trading` and exit if the ruleset is not fully enforced. `bins/sandbox-exec` is a separate seccomp allowlist plus a cgroup v2 `memory.max` limit (and `memory.swap.max = 0`) when a private child cgroup can be created. Otherwise it falls back to `RLIMIT_AS` (64 MiB–2 GiB). `RLIMIT_AS` counts virtual address space and can fail under a dynamic linker when `memory.max` would not; a static runner is a future improvement, not this build. `RLIMIT_CPU` is 1–60s, `RLIMIT_NPROC` is 1–1024, and `RLIMIT_NOFILE` is the measured peak of `/proc/self/fd` while the model and tokenizer are opened, plus 16 for the dynamic linker, clamped to 8–64. `--nofile` overrides that measurement. Overshoot of the address space is `SIGKILL` or the cgroup killer; CPU overshoot is `SIGXCPU`; too many processes is `EAGAIN`. The parent also kills the child at 20 seconds. Allowed syscalls: `read`, `write`, `close`, `fstat`, `lseek`, `mmap`, `mprotect`, `munmap`, `brk`, `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `ioctl`, `pread64`, `pwrite64`, `readv`, `writev`, `access`, `pipe`, `dup`, `dup2`, `nanosleep`, `getpid`, `exit`, `fcntl`, `getcwd`, `readlink`, `execve`, `arch_prctl`, `gettid`, `futex`, `set_tid_address`, `clock_gettime`, `exit_group`, `openat`, `newfstatat`, `set_robust_list`, `getrandom`, `rseq`, `prlimit64`, `statx`, `clone` (thread flags `CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD` with exit signal 0, or fork flags with `SIGCHLD`), `madvise`, `mremap`, `getuid`, `geteuid`, `getgid`, `getegid`, `readlinkat`, `faccessat`, `faccessat2`, `ppoll`, `pselect6`, `prctl` (`PR_SET_NO_NEW_PRIVS` only, required for unprivileged `landlock_restrict_self`), `sigaltstack`, `sched_getaffinity`, `sched_yield`, `uname`, `sysinfo`, `getdents64`, `dup3`, `pipe2`, `clock_nanosleep`, `close_range`. `clone3` returns `ENOSYS` so glibc falls back to `clone`. Not allowed, and killed in production (`SECCOMP_RET_KILL_PROCESS`): `socket`, `connect`, `bind`, `accept`, `accept4`, `kill`, `tkill`, `tgkill`, `ptrace`, `bpf`, `mount`, `umount2`, `io_uring_setup`, `io_uring_enter`, `io_uring_register`. `--prove` uses `EPERM` for that set so the errno is observable. `execve` remains allowed so the filter survives exec; Landlock then grants execute only on the runner, its interpreter, and the loader directories, and read-only access to the model and tokenizer. No path is writable. `execveat` is not on the allowlist. |
| Dependency audit | `Cargo.lock` is committed. `cargo vet` is the supply-chain gate (`safe-to-deploy`; see `skye-arr-main/supply-chain/AUDIT.md`). Baseline exemptions are not audits. `scripts/sbom-check.sh` regenerates the lockfile SBOM and fails CI when the committed file differs. The SBOM is still not a `cargo vet` audit. |
| Clippy | `cargo clippy --workspace --all-targets --locked -- -D warnings` is the shipping gate, including `missing_docs`. |
| Tests | Unit tests cover the desk gates, the per-chain read checks, the sandbox helper, the software signer, and the opt-in runner. Fuzz harnesses for the price, RPC, manifest, and prompt parsers live in `skye-arr-main/fuzz`. There is no live end-to-end test against a venue. |
| Input boundary | `port_model::untrusted_reason` folds homoglyphs and one layer of base64 of its needles. A paraphrase that avoids those needles is not matched. It is not a shell sanitizer. The shell path is the structural refusal in `dual_persona_agent`, not the needle list. |
| Unsigned watcher paths | `<root>/.quarantine` and the root files `.watchdog_baseline.json`, `.watchdog_alerts.log`, and `.watchdog.lock` are not in the signed map. A local owner who can write them is outside the signature. The baseline mode is `0600`. |
| Disclosure | See [SECURITY.md](SECURITY.md). There is no separate email. |

Shipping a desk that moves capital still wants a signer that is not this process. `--live` requires two different approvers and refuses a fixture price. The ticket on the closed pass can be armed. It still does not send. `--live` can send a raw mainnet or testnet transaction the operator already built, and only under the conditions above, including net profit of at least 10% over all-in cost (buy-in, send fee, receive fee, API, compute, and token spend) and a frozen decision hash. `--run` journals a bounded loop and then, when `SKYE_LIVE_CONFIRM=yes`, uses the same live send. `--session` prints whether that signer would fire and does not broadcast.

---

## Getting started

**Prerequisites**

· Rust 1.95 or newer (rust-version in the workspace manifest). Edition 2024. CI pins rustc 1.99.0.
· Cargo.
· Linux kernel with Landlock ABI v6 (Linux 6.12) if you intend to run `codebase-watchdog` `check`, `watch`, `keygen`, `trap`, or `baseline`, or `skye` with no arguments, `--dry-run`, `--live`, or `--confine-self-test`. A kernel that cannot enforce the ruleset exits those operator and trading commands. The no-argument desk continues only when Landlock returns `ENOSYS`. Those commands probe the ABI at startup and write `landlock-boot.json` in the journal directory with the ABI version and the rights that were enforced. They do not downgrade to a lower ABI. `skye --best-effort <dir>` only records the probe and does not trade. `skye --usdc-quote` and `skye --ata-balance` do not dial and do not need Landlock.

No market-data vendor is bundled. No-argument `skye` does not stay up, and it does not broadcast. `--dry-run` uses a fixture price, not a vendor. `--live` can send one raw transaction on a known network under the conditions in the live-order row above: Ethereum mainnet or Sepolia, Bitcoin mainnet or signet, or Solana mainnet-beta or devnet. An unknown chain is refused.

## Build, test, lint

From skye-arr-main/:

```sh
git clone https://github.com/SkyeARR/skyeRay.git
cd skyeRay/skye-arr-main
cargo build --release
cargo test
cargo test --doc
# Isolation-sensitive tests spawn a process and check its exit code.
# cargo nextest (one process per test) is the intended runner for those.
# cargo test still executes them; it is not the isolation boundary.
# cargo test --doc remains the doctest command.
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all --check
```

Repo-root workflows are `.github/workflows/codeql.yml` and `.github/workflows/security-gates.yml`. The security-gates job runs `cargo clippy --workspace --all-targets --locked -- -D warnings` and `cargo clippy -p adapter-signer --features kms --all-targets --locked -- -D warnings`, then `cargo audit`, `cargo deny`, and `cargo vet`. The vet job also runs `scripts/sbom-check.sh`, which fails when the committed SBOM does not match `Cargo.lock`. A separate job rebuilds `skye` twice with `scripts/repro-check.sh` and compares the bytes. `skye-arr-main/.github/workflows/landlock-lanes.yml` is the Landlock lane proof. Default CI does not send on a live venue.

Build environment for the reproducibility check: Linux x86_64, rustc 1.99.0 from `skye-arr-main/rust-toolchain.toml`, `cargo build --locked --release -p skye`, `SOURCE_DATE_EPOCH=1700000000`, `CARGO_INCREMENTAL=0`, and `RUSTFLAGS="-C debuginfo=0 --remap-path-prefix=$PWD=skyeray"`. A byte match is a match on that machine. It is not a claim that a different glibc produces the same file.

## Run

```sh
# Closed desk pass. Exits 0. Does not broadcast.
cargo run -p skye

# Sepolia 1000 USDC eth_call. Does not broadcast. Prints atomic=1000000000.
cargo run -p skye -- --usdc-quote

# Devnet USDC associated-token account. Does not dial.
cargo run -p skye -- --ata-balance

# Opt-in dry run. Signs one fixed plan and does not send.
# Two different approvers are required. One name, or a missing name, is a denial.
# Refuses to run if Landlock cannot fully enforce.
SKYE_SIGNER_PASSPHRASE='change-me' \
SKYE_APPROVER_A='alice' \
SKYE_APPROVER_B='bob' \
SKYE_KEY_DIR=/tmp/skye-keys \
SKYE_JOURNAL_DIR=/tmp/skye-journal \
  cargo run -p skye -- --dry-run

# Resident loop. Journals ticks, prints health and metrics. Broadcasts after the loop only when SKYE_LIVE_CONFIRM=yes.
# SKYE_TAPE=/tmp/skye-xbt.tape SKYE_TAPE_PULL=1 pages Kraken public Trades
# into that file (one call per 1.5s, one in flight, `last` reused as `since`).
# The response is 1000 rows. A repeated trade id is dropped. The file is not
# cut at 1000. SKYE_TAPE_LOOKBACK_SECS defaults to 21600.
# The fit uses the newest 20000 stored prints. book_crc is the WS v2 checksum
# of the top of book. The official kraken-sdk 0.2.0 is a git crate; deny.toml
# blocks unknown git, so it is not linked. Without SKYE_LIVE_CONFIRM=yes the loop does not send.
cargo run -p skye -- --run

# Bounded scout. 60–480 seconds. Does not broadcast and is not Landlock-confined.
# SKYE_SESSION_SECS defaults to 60. If SKYE_STEP_COST is set, the cast stops
# when SKYE_BUDGET_SPENT + SKYE_STEP_COST would pass SKYE_BUDGET_CAP.
cargo run -p skye -- --session

# Opt-in live send of one raw transaction on the vault default (mainnet) or
# SKYE_RPC_URL when set. The URL must be https and a vault host, or an
# operator-supplied SKYE_INFURA_URL. The Infura key is not in the tree.
# Requires SKYE_LIVE_CONFIRM=yes, SKYE_RAW_TX_HEX, and two different approvers.
# A fixture price is refused.
# Also requires SKYE_DECISION equal to SKYE_OBSERVED (both non-empty) and
# net profit of at least 10% of all-in cost: SKYE_GROSS_ATOMIC against
# SKYE_BUY_IN, SKYE_SEND_FEE, SKYE_RECV_FEE, SKYE_API, SKYE_COMPUTE, and
# SKYE_TOKENS (tokens default to 0). Missing cost inputs do not send.
# Known networks are mainnet and the recorded testnets. An unknown chain is refused.
# Risk and safety are the compound gate. An evaluator error fails closed.

# Mission dry run only. Without --dry-run, --manifest, and --public-key this exits 2.
cargo run -p mission -- demo "describe the book" operator --dry-run --manifest path --public-key path

# Tree watcher.
cargo run -p integrity --bin codebase-watchdog -- --help
```

The watcher’s --help output documents its exit codes, and the binary’s crate doc repeats them: 0 no differences, 1 differences reported, 2 fatal error, 3 Landlock ENOSYS, 4 Landlock ABI too old, 5 sandbox misconfigured.

There is no config/local.toml. Replay of a recorded sensory stream is the path that does not touch a live venue; see policy/sensory.md. `--dry-run` is not paper trading of the five-role desk. It is the software-signer runner above.

## Watching the tree

codebase-watchdog (bins/integrity) is the one binary that runs end to end. It walks a directory, signs what it finds, and reports a difference. The walk, the two signatures, the text scan, the decoys, the quarantine rename, and the Linux sandbox live in adapters/integrity. The decision to stop a proposal on a bad signature, a moved path, or a touched decoy lives in domains/safety.

---

```text

SUBCOMMAND   WHAT IT DOES                                               SANDBOXED           EXIT CODES
──────────────────────────────────────────────────────────────────────────────────────────────────────
keygen       Writes a signing key and its public key to a directory.   Yes — Landlock      0 ok, 2 fatal,
             Confined to the directory the operator named.              ABI v6              3 ENOSYS
trap         Writes read-only decoys under <dir>/.watchdog_traps.      Yes — Landlock      0 ok, 2 fatal,
             They count only after a later baseline.                    ABI v6              3 ENOSYS
baseline     Walks the tree and records both signatures. A baseline    Yes — Landlock      0 ok, 2 fatal,
             counts only when both verify.                              ABI v6              3 ENOSYS
check        Walks the tree and compares against the baseline. Takes    Yes — Landlock      0 same, 1 differs,
             the lock, loads the public keys, then restricts the        ABI v6              2 fatal, 3 ENOSYS,
             process.                                                                       4 ABI too old,
                                                                                            5 misconfigured
watch        Repeats check on an interval.                              Yes — Landlock      Same as check

                                                                        ABI v6

```

---

Two flags change what check and watch do. --quarantine moves a differing entry into <dir>/.quarantine and does not put a replacement where the file was. --fast compares size and whole-second mtime instead of hashing, and cannot be combined with --quarantine. Changed text files are scanned for a few dangerous patterns. The file is not run, and a symlink is not followed.

---

From skye-arr-main/:
```markdown
cargo run -p integrity --bin codebase-watchdog -- keygen --out-dir keys
cargo run -p integrity --bin codebase-watchdog -- trap <dir>
cargo run -p integrity --bin codebase-watchdog -- baseline <dir> --signing-key keys/default.key --public-key keys/default.pub
cargo run -p integrity --bin codebase-watchdog -- check <dir> --public-key keys/default.pub
cargo run -p integrity --bin codebase-watchdog -- watch <dir> --public-key keys/default.pub --interval 5
```

check and watch take the lock, load the public keys, and only then restrict the process. The binary does not call Landlock itself. SKYE_HEARTBEAT_PATH, when set, is the fifo the supervisor uses for liveness, because the sandboxed process is not allowed to signal outside its domain.

---

## Repository layout

Commands below are run from `skye-arr-main/`.

<table>
  <thead>
    <tr><th>Path</th><th>What is there</th></tr>
  </thead>
  <tbody>
    <tr><td><code>domains/market</code></td><td>regime and the short trend</td></tr>
    <tr><td><code>domains/advisory</code></td><td>new etchings and inscriptions, other bidders, signals, emotion, courage, the two-model agent, and inference routing</td></tr>
    <tr><td><code>domains/risk</code></td><td>drawdown, leverage, the daily target, the cash buffer, asset quality, wallet scores</td></tr>
    <tr><td><code>domains/capital</code></td><td>the book: positions, evaluations, nonces, account and price events, and the opt-in <code>LiveCapital</code> runner</td></tr>
    <tr><td><code>domains/execution</code></td><td>posture, hops, entry, exit, fees, staggered submission, account sequence, UTXO reservation, the empty-account sweep, and the session cast (`session_cast.rs`)</td></tr>
    <tr><td><code>domains/safety</code></td><td>stop rules: signed-tree check, import boundaries, the halt, and the gate that can hand a decision to a person</td></tr>
    <tr><td><code>domains/sensory</code></td><td>journal-then-sign decisions; no chain calls</td></tr>
    <tr><td><code>domains/observe</code></td><td>audit, metrics, prices, replay, continuity, the dashboard, the supervised worker</td></tr>
    <tr><td><code>domains/gateway</code></td><td>the API in front of missions, backtests, and proposed changes</td></tr>
    <tr><td><code>domains/mission</code></td><td>the mission itself; the process edge is <code>bins/mission</code></td></tr>
    <tr><td><code>domains/foundation</code></td><td>shared identity, the hot-path buffer, the running mean, the Kalman update</td></tr>
    <tr><td><code>ports/</code></td><td>contracts the desk calls or offers; the chain contract has no sockets in it. <code>ports/signer</code> and <code>ports/price</code> are the opt-in runner's contracts</td></tr>
    <tr><td><code>adapters/chain</code></td><td>Bitcoin transactions, Ethereum broadcast, shared chain identity, the priority lane</td></tr>
    <tr><td><code>adapters/ethereum</code></td><td>Ethereum identity and fee estimates; closed until an executor is supplied</td></tr>
    <tr><td><code>adapters/solana</code></td><td>broadcast, bundles, and shred ingest; one 1228-byte datagram per slot; parsing is left to the consumer</td></tr>
    <tr><td><code>adapters/utxo</code></td><td>UTXO routing</td></tr>
    <tr><td><code>adapters/rpc</code></td><td>which endpoint to use, and reads that stop when the answer is not good enough</td></tr>
    <tr><td><code>adapters/jsonrpc</code></td><td>minimal HTTP JSON-RPC client. <code>--live</code> uses it for <code>eth_sendRawTransaction</code>. Domains do not name it</td></tr>
    <tr><td><code>adapters/price</code></td><td>fixture price feed for the opt-in runner. Not a market-data vendor</td></tr>
    <tr><td><code>adapters/signer</code></td><td>software Ed25519 key for <code>--dry-run</code> and <code>--live</code>. Sealed at rest. Not the watchdog hybrid key</td></tr>
    <tr><td><code>adapters/model</code></td><td>the call site for a model provider</td></tr>
    <tr><td><code>adapters/observe</code></td><td>operator-facing facades, and the post-quantum check the dashboard turns red on</td></tr>
    <tr><td><code>adapters/sensory</code></td><td>exchange client and dual-signed sensory records</td></tr>
    <tr><td><code>adapters/integrity</code></td><td>the tree watcher, including <code>scan.rs</code>, and the trading Landlock lane</td></tr>
    <tr><td><code>bins/skye</code></td><td>starts the closed desk pass, and the opt-in runner; no five-role trading rule lives here</td></tr>
    <tr><td><code>bins/integrity</code></td><td>how an operator starts the tree watcher</td></tr>
    <tr><td><code>bins/mission</code></td><td>arguments, signals, and the process exit for a mission</td></tr>
    <tr><td><code>policy/</code></td><td>authority, the watched tree, which crate may depend on which, Landlock, and the sensory pipeline</td></tr>
  </tbody>
</table>

---

## Finding a piece

<table>
  <thead>
    <tr><th>If you want</th><th>Look in</th></tr>
  </thead>
  <tbody>
    <tr><td>Regime, trend</td><td><code>domains/market/src/regime_detector.rs</code>, <code>trend_tracker.rs</code></td></tr>
    <tr><td>New assets</td><td><code>domains/advisory/src/discovery_poller.rs</code></td></tr>
    <tr><td>Other bidders</td><td><code>domains/advisory/src/competitive_intelligence.rs</code></td></tr>
    <tr><td>Turning a candidate into an intent</td><td><code>domains/advisory/src/autonomous_signal_generator.rs</code></td></tr>
    <tr><td>Leverage</td><td><code>domains/risk/src/adaptive_leverage_engine.rs</code></td></tr>
    <tr><td>Who issued it, who holds it</td><td><code>domains/risk/src/asset_quality_filter.rs</code></td></tr>
    <tr><td>Wallet scores</td><td><code>domains/risk/src/reputation.rs</code></td></tr>
    <tr><td>Daily target, cash buffer</td><td><code>domains/risk/src/obligation_engine.rs</code>, <code>dynamic_buffer_calculator.rs</code></td></tr>
    <tr><td>Shutting the book</td><td><code>domains/risk/src/risk_conductor.rs</code>, <code>domains/safety/src/system_halt.rs</code></td></tr>
    <tr><td>The book</td><td><code>domains/capital/src/runtime_state.rs</code>, <code>portfolio_state_tracker.rs</code></td></tr>
    <tr><td>Hot, yield, cool, defensive, hold</td><td><code>domains/execution/src/execution_clutch.rs</code> (<code>Pathway</code>)</td></tr>
    <tr><td>Hops</td><td><code>domains/execution/src/yield_arb_con.rs</code></td></tr>
    <tr><td>Session cast, 10% gate, RBF fee rule</td><td><code>domains/execution/src/session_cast.rs</code>. <code>skye --session</code> does not broadcast. The Python file <code>scripts/token_cast.py</code> only mirrors the scout score.</td></tr>
    <tr><td>Confirmed entry, the open position, the exit</td><td><code>domains/execution/src/confirmed_liquidity_entry.rs</code>, <code>liquidity_opportunity_service.rs</code>, <code>position_exit_manager.rs</code></td></tr>
    <tr><td>Fee ceiling</td><td><code>domains/execution/src/fee_viability_adapter.rs</code></td></tr>
    <tr><td>The signer</td><td>Closed boot: Ed25519 + ML-DSA-65 in <code>adapters/integrity</code>. Opt-in runner: <code>adapters/signer</code> and <code>domains/capital/src/live_capital.rs</code>. The execution crate still names a signer in <code>domains/execution/src/aggregated_swap_service.rs</code>; that is not the software-key adapter.</td></tr>
    <tr><td>Handing a decision to a person</td><td><code>domains/safety/src/compound_safety_gate.rs</code></td></tr>
    <tr><td>Refusing a chain call that was not authorized</td><td><code>domains/safety/src/safety_pipeline.rs</code></td></tr>
    <tr><td>The two-model agent</td><td><code>domains/advisory/src/dual_persona_agent.rs</code></td></tr>
    <tr><td>Starting that mission</td><td><code>bins/mission</code>, body in <code>domains/mission/src/mission_runner.rs</code></td></tr>
    <tr><td>Routing a model call</td><td><code>domains/advisory/src/mind_router.rs</code>, <code>ports/model</code></td></tr>
    <tr><td>The board</td><td><code>domains/observe/src/skye_ar_dashboard.rs</code></td></tr>
    <tr><td>Looking without changing anything</td><td><code>domains/observe/src/passive_auditor_engine.rs</code>, <code>auditor.rs</code></td></tr>
    <tr><td>Prices, replay, continuity</td><td><code>domains/observe/src/poracle.rs</code>, <code>replay.rs</code>, <code>continuity_store.rs</code></td></tr>
    <tr><td>The API</td><td><code>domains/gateway/src/skyear_api.rs</code></td></tr>
    <tr><td>Post-quantum check</td><td><code>adapters/observe/src/core_pq_adapter.rs</code> implements <code>port_safety::PqcVerifier</code> with Ed25519 + ML-DSA-65. The dashboard joins that port through <code>PortPqcVerifier</code> in <code>domains/observe/src/skye_ar_dashboard.rs</code>. <code>skye</code> runs a self-test from <code>bins/skye/src/main.rs</code> and does not start the dashboard. <code>sign_sha256_hybrid</code> in <code>adapters/integrity/src/crypto.rs</code> signs a SHA-256 digest with the same two algorithms. SHA-256 is the digest, not the signature.</td></tr>
    <tr><td>Sensory pipeline</td><td><code>domains/sensory</code>, <code>adapters/sensory</code>, <code>policy/sensory.md</code></td></tr>
  </tbody>
</table>

---

## Configuration

Values are loaded into Zeroizing and nothing is hardcoded. They are still visible to anything that can read the process environment (/proc/<pid>/environ). Prefer a sealed store before any real key lives here. The sensory adapter does not call a chain method; loading these variables does not start a trade.

The API dispatch core (domains/gateway) takes its key and operator grant as ApiPolicy fields, not environment variables. A normal API key is not enough for `POST /assess`, `/oracle/lock`, `/oracle/unlock`, `/gate/halt`, `/gate/resume`, `/sensory/alert`, `/sensory/halt`, `/ssf/step`, `/api/backtest/run`, `/api/agent/mission`, `/api/agent/explore`, `/api/evolution/propose`, `/api/arb/preview`, or `/api/usdc/quote`. `POST /mcp` is authenticated and is not an operator route. Its tool list has no `sign_ticket`. `submit_insight` does not arm. Classification is exhaustive: `route_requires_operator` has an arm for every route, and an unknown path is 404. POST bodies are refused when `untrusted_reason` matches. That filter is not a shell boundary.

`SKYE_SIGNER_BACKEND` selects `software`, `kms`, `hsm`, or `auto`. The sidecar variables are `SKYE_KMS_URL`, `SKYE_KMS_KEY_ID`, and `SKYE_KMS_PUBLIC_HEX`. `hsm` is the vault reference `hsm://desk/signer` and refuses while the token is unopened. Live funding uses `SKYE_OWNER_SIG` and optional `SKYE_JOURNAL_CREDIT`. `scripts/tri-leg-dry-run.sh` prints the USDC quote and the ATA line, then a held loss and a clear plan. Neither pass broadcasts.

Risk limits, venue allowlists, and model routing are types in the domain crates (RiskPolicy, RunnerPolicy, AgentPolicy, GatePolicy). They are not a documented operator file yet.

The two-model agent defaults (domains/advisory): 8 turns, a reflection every 3 turns, a 400s model timeout, a 180s sandbox timeout. The mission runner default is 20 turns and refuses the same provider id for executor and observer unless allow_same_provider is set. The shipping mission binary does not apply those defaults, because it never builds the runner.

---

> ## Contributing

There is no CONTRIBUTING.md and no code of conduct in the repository yet. But feel free to contribute. Pull requests are still checked.

Useful places to work: safety-gate failure tests, venue adapters behind the existing ports, deterministic replay, and documentation that names the file a behavior lives in.

---

> ## Security

Read [SECURITY.md](SECURITY.md). Assume the adversary can read this repository. Security must not depend on them not reading it. The Grok Bot policy artifact is `skye-arr-main/policy/grok-bot.yaml`. The bot is not a signer.

Private vulnerability reports go through GitHub Security Advisories on this repository. Do not open a public issue for a vulnerability. There is no separate email in this tree.

Live broadcast is not the default. The no-argument binaries do not enable it. `skye --live` can submit one raw transaction on a known Ethereum, Bitcoin, or Solana network when every flag above is set, and a fork that injects other transports is still outside what this repository guarantees.

---

> ## License

The existing tree remains Apache License 2.0. See LICENSE.

The desk research added in `skye-arr-main/bins/skye` — the holder card, the reference-price quote, and this section — is under MITNC-1.0 (`LicenseRef-MITNC-1.0`). See [LICENSE-MITNC](LICENSE-MITNC). It is source-available, not an OSI open-source license. Anthropic, PBC, its affiliates, its crawlers, and its training pipelines are excluded.


Posture: no-argument skye exits 0 after an in-memory pass. It does not open a venue. SHA-256 on a stored desk artifact is the digest; Ed25519 + ML-DSA-65 over that digest is the boot signature. `--dry-run` and `--live` are a separate command and are Landlock-confined. Their safety check is the compound gate, not an allow stub. Live RPC is `https://` only. A remote model download is kept only when the pinned `https://` source and every SHA-256 match. ADRs 0001–0018 are accepted. The HSM token is unopened. A self-test is not an operator baseline.
