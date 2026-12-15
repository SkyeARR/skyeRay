# ADR 0013 — skye_bot

* Status: proposed
* Date: 2026-12-15
* Deciders: SkyeARR (owner). Drafted by the build agent. Not accepted until the owner signs.

## Context

A Grok Bot on the same account as the operator would be able to see tools it must not call.

## Decision

Until this ADR is signed, the Bot stays external and operator-mediated. The contract is `docs/grok-bot-connector.md` (one document for the governance rule and the adapter contract). The module, when it exists, is a thin client: it reads `skyear_api` and writes `AgentInsight`. It holds no key and cannot call `sign`. `sign_ticket` is not an MCP tool. REST `POST /ticket/{id}/sign` is operator-gated.

Advanced raise: the Bot is not a role and not a signer. The alternative, a Bot that shares the operator grant, is rejected.

## Consequences

No Bot credentials are added to this repository. Connecting one is an owner action on a separate account.

## Open questions

* Which account is the Bot account, and is enterprise audit logging enabled on it?
