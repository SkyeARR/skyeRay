# Testnet cycle (WO-7)

Status: not executed. This document is the plan. It is not a record that the cycle ran.

Chain: Ethereum Sepolia only. `chain_id` is 11155111. There is no mainnet chain id and no mainnet address in this file. The funded address is supplied by the owner at run time and is not stored here.

Steps, in order, all on Sepolia:

1. Owner funds a Sepolia address out of band. The funding record is an owner-signed `FundingRecord`.
2. Desk roles write artifacts. Models may attach `AgentInsight`. Insight does not arm.
3. A `Plan` names Sepolia (`chain_id` 11155111), a nonce, a size, and an idempotency key.
4. One operator signature arms the `CapitalTicket`.
5. Build the unsigned transaction. A separate signer process signs the SHA-256 digest. The private key does not enter the model or the bot.
6. Broadcast the same bytes. A retry of different bytes under the same idempotency key is refused.
7. Wait for a receipt, then record settlement, Reflect, and an Adaptive proposal. Adaptive does not change a policy constant unless the owner signs the feedback decision.

`TESTNET_CYCLE_RECORDED` stays false until the owner records this cycle offline. Sepolia submit and `LiveCapital` stay closed until that flag and ADR-0010 are both signed. No mainnet.
