# ADR 0013 — skye_bot

* Status: accepted 2026-12-20 by SkyeARR
* Date: 2026-12-15
* Deciders: SkyeARR (owner). Accepted.

## Context

A Grok Bot on the same account as the operator would be able to see tools it must not call.

## Decision

The Bot stays external and operator-mediated. The contract is `docs/grok-bot-connector.md` (one document for the governance rule and the adapter contract). The module is a thin client: it reads `skyear_api` and writes `AgentInsight`. It holds no key and cannot call `sign`. `sign_ticket` is not an MCP tool. REST `POST /ticket/{id}/sign` is operator-gated. A live connector stays closed until the owner supplies `bot_account_id` and `enterprise_audit_enabled` is true.

Advanced raise: the Bot is not a role and not a signer. The alternative, a Bot that shares the operator grant, is rejected.

## Consequences

No Bot credentials are added to this repository. Connecting one is an owner action on a separate account.

## Amendment (final directive, accepted)

One Bot account per VM. Connectors and Vault keep secrets and OAuth tokens away from the model. Read tools and `submit_insight` are separate from `sign`. The contract records `bot_account_id` as owner-supplied, `enterprise_audit_enabled` as required before a live connector, `tool_result_hashes`, field redaction, and a rate limit. The Bot holds no key, has no payment capability, no repo write, and no exchange, KMS, or GitHub sign-in. `can_execute_role` is false for `GrokBotConnector`. The account id stays an owner input; it is not invented here. Acceptance does not add Bot credentials.
