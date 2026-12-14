# Per-role RPC capability sets

Not implemented. This note is the follow-on.

The live client has one method allowlist (`RpcMethod` / `ALLOWED_METHODS`). Every configured endpoint can be asked for any name on that list. That is tighter than a regex, and it still lets a read-only adapter name `eth_sendRawTransaction`.

A later change should split the list:

- Read-only adapters expose `eth_call`, `eth_getBalance`, `eth_blockNumber`, `eth_chainId`, `eth_getTransactionReceipt`, `getbestblockhash`, `getrawtransaction`, `getGenesisHash`, `getHealth`, `getSlot`, and `getSignatureStatuses`. They do not expose a send method.
- Write-capable endpoints keep the send methods (`eth_sendRawTransaction`, `sendrawtransaction`, `sendTransaction`) and still use that same narrow list. They do not gain `admin_*`, `debug_*`, `personal_*`, `eth_sendTransaction`, `miner_*`, `txpool_*`, or `eth_subscribe`.

The trading path would pick the set from the endpoint's role, not from the caller-supplied method string. This milestone does not do that split.
