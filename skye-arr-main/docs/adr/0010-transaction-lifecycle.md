# ADR 0010 — Transaction lifecycle

* Status: proposed
* Date: 2026-12-15
* Deciders: SkyeARR (owner). Drafted by the build agent. Not accepted until the owner signs.

## Context

`Plan` was intent without chain id, nonce, or a byte-identical retry rule. `LiveCapital` could broadcast in live mode.

## Decision

Build an unsigned payload from the plan. A separate signer process signs the SHA-256 digest. The same idempotency key accepts only the same bytes. Ethereum must be Sepolia (`chain_id` 11155111) with an explicit nonce. Bitcoin and Solana use chain id 0 in this reference and confirm by digest, not by a live txid. `domain_foundation::ADR_0010_SIGNED` is false. `LiveCapital` and `live_send` refuse while it is false.

Advanced raise: live mode no longer broadcasts on construction. The flag is the gate, and the test fails if the gate is removed.

## Consequences

Turning the flag on without a signed copy of this ADR would be a lie. The owner flips it in a later commit after WO-7 is recorded.

## Open questions

* Which signer process is the production boundary, software or KMS, on the first testnet cycle?
* Is the reference digest enough, or does Bitcoin confirmation require a double-SHA256 txid computed from real transaction bytes?
