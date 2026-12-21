# End-to-end tiers

The harness is `domain_execution::e2e_dry_run` and `skye --e2e-dry-run`.

| Tier | What runs | Gate |
| :--- | :--- | :--- |
| Mock | Canned read, armed ticket, canned receipt. Exits 0 only if all three artifacts are recorded. | CI |
| Venue read-only | Quorum read. `#[ignore]` until the owner names endpoints. | not CI |
| Testnet | `#[ignore]` until a funded test account exists. | not CI |
| Live | Not a test. The default path uses the policy gates. Default CI does not send. | operator |

`MockVenue` is `MockTransport`. It does not open a socket.
