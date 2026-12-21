# ADR 0020: Production execution path

Status: accepted 2026-12-21 by SkyeARR

The default desk builds Ethereum, Bitcoin, and Solana transactions from the plan, signs them through the production signer, and submits through provider failover. Venue order placement and status use Binance or Coinbase when the operator keys are present. The model provider posts to the SpaceXSI responses API when `XAI_API_KEY` is set. Model output stays untrusted and cannot arm a ticket.

The default path uses the policy gates. `SKYE_LIVE_CONFIRM=yes` is not required when `policy/desk-live.yaml` loads. An unprovisioned or offline no-argument run holds and exits 0 after the bounded ticks. It does not send.

The HSM session opens only when the operator module and PIN are present. This process does not claim the token is open. Software keys are not a fallback for the default pathway.
