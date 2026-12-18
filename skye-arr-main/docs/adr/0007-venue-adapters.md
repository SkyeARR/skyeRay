# ADR 0007 — Venue adapters

* Status: accepted 2026-12-18 by SkyeARR
* Date: 2026-12-15
* Deciders: SkyeARR (owner). Accepted.

## Context

Runner and transports are minimal. `--dry-run` reads a fixture quote; `--live` uses `HttpsEndpoint` with a circuit breaker and idempotent retry, but that is not a production venue. `run_verified_model` runs a local hash-checked bundle only; remote inscription import is blocked.

`HttpsEndpoint` is the hand-rolled HTTP/1.1 codec on rustls 0.23. ADR 0001 accepted Option A. This ADR does not replace that codec.

## Decision

A production adapter has all of: TLS via rustls, a circuit breaker, a health check, quorum reads, idempotent sends, receipt confirmation, no key logging, no re-signing, and no non-idempotent retry.

The reference adapter is read-only. It reads Bitcoin block height from mempool.space and blockstream.info through `HttpsEndpoint::get` (same codec, GET on the origin, path checked before dial). If the heights differ, it returns `VenueError::Disagreement` and does not serve either value. The audit artifact names both providers. `submit_refused` is the write path.

The disagreement test fails if the height comparison is removed.

Rejected: a majority of two. Two sources have no majority. Disagreement is failure.

Rejected: a new HTTP stack (`hyper`, `reqwest`) for this read. ADR 0001 refuses Option B. This acceptance does not add a trust root.

Per-chain submission strategy, not implemented as a send: Ethereum single-provider submit plus same-bytes retry plus receipt confirm; Solana rotate peers with the same signed bytes plus finality confirm; Bitcoin single-provider `sendrawtransaction` plus txid confirm.

Advanced raise: the Bitcoin read no longer stops at "two domains were declared". The reference path has two named providers and a failing test for disagreement.

## Consequences

`HttpsEndpoint` gained `get` for a constrained path. POST JSON-RPC is unchanged. Live send is unchanged. Calling `read_bitcoin_tip` performs network I/O; tests do not call it.

## Open questions

Answered by the owner:

* CI calls the pure disagreement function. It does not dial the public endpoints.
* The first non-refusing write identity is mainnet on Ethereum, Bitcoin, and Solana, through `guarded_broadcast`, the vault rate budget, and `SKYE_LIVE_CONFIRM=yes`. Unknown chains still fail. The recorded test networks still parse.
