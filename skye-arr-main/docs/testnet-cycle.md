# Testnet cycle (WO-7)

Status: executed. The record is `docs/work/testnet-observation.toml`, not this plan. This file still stores no address and no transaction hash. `TESTNET_CYCLE_RECORDED` is true because that observation has a Sepolia spend, a signet spend, and a finalized devnet spend. No mainnet.

Three chains, no mainnet. No mainnet address is stored here. The funded address on each chain is supplied by the owner at run time.

| Chain | Identity | Finality |
|---|---|---|
| Ethereum | Sepolia, chain id 11155111 | 12 confirmations |
| Bitcoin | signet. testnet4 is not selected. This cycle did not use mainnet | 6 confirmations |
| Solana | devnet | finalized |

`TestnetCycleRecord` is those three `ChainRef` values. Chain id 1, Bitcoin mainnet, and the Solana mainnet-beta genesis are known networks on the live pathway. They are not this cycle. The prefix itself is not copied into this file.

Steps, in order, on each chain:

1. Owner funds a testnet address out of band. The funding record is an owner-signed `FundingRecord`. Treasury attests. That attestation is not a vote. The cap is checked before build.
2. Desk roles write artifacts. Models may attach `AgentInsight`. Insight does not arm.
3. A `Plan` names the chain through `ChainRef`, a size, and an idempotency key. Ethereum also names a nonce. The plan hash is the shared canonical encoding.
4. One hybrid operator seal (Ed25519 + ML-DSA-65) arms the `CapitalTicket`. Format-only hex does not.
5. Build the unsigned preimage from `Plan::canonical_bytes`. A separate signer process produces the chain signature. The record seal and the chain key are different. The private key does not enter the model or the bot.
6. Broadcast the same bytes. A retry of different bytes under the same idempotency key is refused and the artifact names both hashes.
7. Wait for a receipt at the finality above, then record settlement, Reflect, and an Adaptive proposal. Adaptive does not change a policy constant unless the owner signs the feedback decision.

Negative paths are planned, not executed, two per chain: schema-refused model output, and a different-bytes retry. The same two apply to Sepolia, signet, and devnet. No mainnet identifier is in either path.

`LiveCapital` live mode calls its injected executor when both live flags are true. `broadcast_now` in this domain still has no socket. `skye --live` submits only after `SKYE_LIVE_CONFIRM=yes` and only after the adapter has read a known network: Ethereum mainnet or Sepolia, Bitcoin mainnet or signet, or Solana mainnet-beta or devnet. An unknown chain is refused. This cycle did not use mainnet. No mainnet.

The observation file is the record of the three spends. This plan still stores no address. The signet spend was included in a signet block. The observation names that block and does not claim 6 confirmations.
