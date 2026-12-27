A review rejects a `Cargo.toml` that points outward.

| Crate kind | May depend on | May not depend on |
|---|---|---|
| `domain-foundation` | nothing in this workspace | ports, other domains, adapters, bins |
| any other `domain-*` | `domain-foundation`, the ports it calls | adapters, bins |
| `port-*` | `domain-foundation` | domains that are not foundation, adapters, bins |
| `adapter-*` | the port it implements, `domain-foundation` | bins, domain services |
| `bins/*` | the driving ports it calls, the adapters it constructs | nothing further; it contains no rule |

`landlock` is a dependency of `adapter-integrity` only. `domain-safety` cannot name it.
`bins/mission` calls `domain-mission`. That is the process edge, not a domain rule.
`bins/skye` calls `domain-safety::safety_pipeline` on the no-argument desk, and `domain-capital` on `--dry-run` and `--live`. That is the same kind of edge: the binary wires ports. The opt-in runner's risk and safety checks are allow-stubs for one fixed plan id. They are not the compound gate and they are not a trading rule. `--arb` is a separate entry. It calls `domain-execution::tri_leg`, which holds a loss, a missing owner, a second name when `approvers_required` is 2, or a notional breach before the software signer. `--arb-live` signs a clear plan, then calls the same live runner as `--live` for `SKYE_RAW_TX_HEX`. The runner still requires `SKYE_LIVE_CONFIRM=yes`, the signer, the journal, Landlock, the profit gate, and a known network. Solana `sendTransaction` names `encoding` `base64`.
`adapter-jsonrpc` is the auxiliary HTTP client. The typed lane is `adapter-sdk` (Alloy, `alloy-contract`, `solana-rpc-client` 4.4.2, `rust-bitcoin`, `bitcoincore-rpc`). `ChainRpc::Official` is that lane. `ChainRpc::Auxiliary` does not post and does not send. A domain crate must not name either. `adapter-sdk` may dial a known mainnet identity for `eth_chainId`, `getGenesisHash`, or `getblockchaininfo`. Send methods stay refused on that helper. Bitcoin Core auth on this lane is `Auth::None` for signet and mainnet: no cookie and no socket. USDC on Base and USDC on Aptos are one `Lane::UsdcBaseAptos` variant and `send("quote")` returns a Circle contract, not a transfer. `sepolia_usdc_quote_1000` is an `eth_call` for 1000 USDC (`1_000_000_000` atomic) and `broadcast_usdc_approval` refuses. `adapter-monero` links `monero-clsag` and still refuses spend.


Posture: A domain crate must not depend on an adapter. This file is the review rule. It does not compile a crate and it does not open a socket.
