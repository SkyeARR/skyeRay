# Grok Bot connector contract

Status: accepted 2026-12-20 by SkyeARR. This is the single statement of the Bot rule (work orders B3 and V3). Do not keep a second copy.

The Bot is external and operator-mediated. ADR-0013 is accepted. A live connector stays closed until the owner supplies the account id and enterprise audit is enabled.

- No public API of its own. It calls `skyear_api` read routes and `POST /ticket/{id}/insight` only.
- One Bot account per deployment, separate from any other Bot account. One VM per account is the vendor's constraint, not a SkyeRay isolation claim.
- OAuth 2.1 + PKCE on a remote HTTPS connector. No stdio transport on the desk host.
- Read-only tools: `get_ticket`, `get_position`, `get_artifacts`, `get_ledger_summary`. `submit_insight` is the only write, and it writes an attachment. It does not set a ticket field. `sign_ticket` is not in the tool list. `POST /ticket/{id}/sign` stays operator-gated on REST.
- The connector is read-only apart from that attachment. Field redaction happens before a tool result reaches the model. Each tool result is recorded as `tool_result_hashes` (SHA-256 of the returned bytes). The hash is not an authorization.
- The connector does not enumerate tickets. Insight posts use the API rate limit.
- No payment capability. No repository write. No exchange, KMS, or GitHub sign-in.
- Vault and connectors keep secrets and OAuth tokens away from the model. The Bot holds no key and cannot call `sign`.
- Enterprise inference hooks and audit logs are used when the vendor account provides them. Their absence does not grant the Bot a key.
- An `AgentInsight` is an attachment. It cannot arm a `CapitalTicket`.
