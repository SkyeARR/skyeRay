# Grok Bot connector contract

Status: proposed. This is the single statement of the Bot rule (work orders B3 and V3). Do not keep a second copy.

The Bot is external and operator-mediated until ADR-0013 is signed. It is not in the signed pipeline.

- No public API of its own. It calls `skyear_api` read routes and `POST /ticket/{id}/insight` only.
- One Bot account per deployment, separate from any other Bot account. One VM per account is the vendor's constraint, not a SkyeRay isolation claim.
- OAuth 2.1 + PKCE on a remote HTTPS connector. No stdio transport on the desk host.
- Read-only tools: `get_ticket`, `get_position`, `get_artifacts`, `get_ledger_summary`, `submit_insight`. `sign_ticket` is not in the tool list. `POST /ticket/{id}/sign` stays operator-gated on REST.
- No payment capability. No repository write. No exchange, KMS, or GitHub sign-in.
- Vault and connectors keep secrets and OAuth tokens away from the model. The Bot holds no key and cannot call `sign`.
- Enterprise inference hooks and audit logs are used when the vendor account provides them. Their absence does not grant the Bot a key.
- An `AgentInsight` is an attachment. It cannot arm a `CapitalTicket`.
