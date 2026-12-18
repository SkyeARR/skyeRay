# ADR 0006 — End-to-end test tiers

* Status: accepted 2026-12-18 by SkyeARR
* Date: 2026-12-15
* Deciders: SkyeARR (owner). Accepted.

## Context

No live end-to-end test against a venue. The test section explicitly says so.

A live test without a funded account and an explicit confirmation would be a send. `SKYE_LIVE_CONFIRM=yes` stays the gate for any real submission.

## Decision

Four tiers:

1. Mock transport. `MockVenue` is `MockTransport` in `plan_runner`. It returns canned reads and a canned receipt. `skye --e2e-dry-run` runs it and exits 0 only when every step recorded an artifact (`mock-read`, `mock-ticket`, `mock-receipt`). The unit test fails if a step is not recorded.
2. Venue read-only (quorum). Ignored until the owner names endpoints. The Bitcoin tip adapter in ADR 0007 is the shape.
3. Venue testnet. Ignored until the owner provides an endpoint and a funded test account.
4. Live. Requires `SKYE_LIVE_CONFIRM=yes` and is not a default test. No live send was added.

The harness is `domains/execution::e2e_dry_run`, the `--e2e-dry-run` flag, and `tests/e2e/README.md`. It is not the `--live` path.

Rejected: a CI job that hits mainnet. That is a live send with extra steps.

Rejected: treating ignored tests as coverage. They do not run. The mock tier is the one that runs.

Advanced raise: artifact recording is part of the exit code, not a log line someone might skip.

## Consequences

CI runs the mock tier. The upper tiers stay `#[ignore]` and do not fail the build by being absent.

## Open questions

Answered by the owner:

* The tier-3 accounts are the ones already recorded in `docs/work/testnet-observation.toml`. The owner funded those. New mainnet addresses in the vault are unfunded public addresses. Their private keys are not in the tree.
* Read-only quorum stays out of default CI so the build stays offline. The operator verifies the vault endpoints. The mock tier is what CI runs. Live send is not a default test.
