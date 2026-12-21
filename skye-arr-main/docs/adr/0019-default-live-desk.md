# ADR 0019: Default live desk

Status: accepted

## Context

The no-argument process used to boot in-memory factories that refused `send_transaction` and `execute`. Live send was a separate opt-in runner behind `SKYE_LIVE_CONFIRM=yes` and a caller-supplied raw transaction.

## Decision

The default posture is live after safety gates. No-argument `skye` loads `policy/desk-live.yaml`, wires the production factories, and runs the resident loop. Broadcast happens only when the HSM or KMS signer is open, the price is tagged, the journal is durable, the risk cap and two policy approvers pass, and the funding signature is present. A missing gate fails closed. Software keys are not a silent fallback. `SKYE_RAW_TX_HEX` remains an emergency override. The default network stays mainnet. The HSM session opens only when the operator module and PIN are present.

## Consequences

Default CI sets `SKYE_OFFLINE=1` and does not dial a venue. An unprovisioned process exits without sending.
