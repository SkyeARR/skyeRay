# ADR 0002 — General-purpose runner

* Status: accepted 2026-12-18 by SkyeARR
* Date: 2026-12-15
* Deciders: SkyeARR (owner). Accepted.

## Context

Live chain send is still one caller-supplied raw transaction. No-argument `skye` boots in-memory factories, runs one safety pass, and exits 0; `send_transaction`/`execute` return an error; `LiveCapital` returns `broadcast_refused` even after two control votes. `skye --live` is a separate path that submits one already-signed payload after `SKYE_LIVE_CONFIRM=yes`. There is no general-purpose runner.

The previous runner (`bins/skye/src/runner.rs`) takes a fixed plan id, a mode, and a broadcast callback. It does not name venue, chain, pair, side, size, limit, expiry, or an idempotency key. That is adequate for one dry-run and not a plan type.

## Decision

`Plan` names venue, chain, asset pair, side, size, limit price, expiry, and an idempotency key. `CapitalTicket` is armed only after the two control votes. `run_plan` refuses when the venue/chain pair is not in the registry, the ticket is not armed, or the expiry has passed, then delegates to a per-chain adapter and records an audit artifact (plan key, ticket id, adapter, result).

EIP-4337 is the prior art: a `UserOperation` is not the transaction. A bundler submits it to `EntryPoint`. The plan is not the transaction.

Per-chain submission, when an owner-accepted adapter exists:

* Ethereum: one provider, retry the same signed bytes, confirm the receipt.
* Solana: rotate peers with the same signed bytes, confirm finality.
* Bitcoin: one provider `sendrawtransaction`, confirm the txid.

Rejected: one universal transaction builder. Chains do not share a byte layout, a nonce, or a finality rule.

Rejected: serving the current `run_plan` callback as the general runner. It cannot express expiry or idempotency, so a retry cannot be proven identical.

The reference implementation is `domains/execution/src/plan_runner.rs`. `MockTransport` returns a canned receipt. `RefusingAdapter` is the write default. `SKYE_LIVE_CONFIRM=yes` is unchanged. No live send was added.

Advanced raise: the silent "a callback is a runner" path is now an explicit type with a disarmed-ticket test that fails if the arming check is removed.

## Consequences

Callers must build a `Plan` and an armed `CapitalTicket` before submission. The existing desk runner stays for `--dry-run` and `--live`. Acceptance does not replace that runner and does not drop `SKYE_LIVE_CONFIRM=yes`.

## Open questions

Answered by the owner:

* The ticket is armed by the owner. The default count is one. `SKYE_APPROVERS_REQUIRED=2` still demands a second distinct name, `SKYE_APPROVER_B`. The typed confirmation is a deliberate-action gate, not that second person. It is not stored on a chain.
* Per-chain submission is accepted for Ethereum, Bitcoin, and Solana. The default network is mainnet. The recorded test networks still parse.
