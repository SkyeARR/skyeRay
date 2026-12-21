# Funding and reconciliation

Chain sends retry the same signed bytes and fail over to the next configured provider. A timeout is not treated as a rejection. Ethereum confirmation re-reads the receipt and refuses when the receipt disappears or the block hash changes.

`skye --reconcile` needs `SKYE_TXID`. It reports `confirmed`, `pending`, or `reverted`.

Venue orders use `SKYE_BINANCE_KEY` / `SKYE_BINANCE_SECRET` or `SKYE_COINBASE_KEY` / `SKYE_COINBASE_SECRET` / `SKYE_COINBASE_PASSPHRASE`. Missing keys leave venue order entry closed.

This tree does not contain an independent audit. `supply-chain/audits.toml` has no audit rows. Cargo vet waivers are not audits. Default CI does not send. Testnet or staging evidence has to be recorded by an operator run against named endpoints and a funded test account.
