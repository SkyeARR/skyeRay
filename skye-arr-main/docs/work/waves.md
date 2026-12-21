# Waves

Wave 0 is this inventory. It writes `docs/work/backlog.toml` and this file. It does not edit source. Lanes start after the Wave 0 commit.

The directive names logical modules (`plan_runner`, `ticket_desk`, `tx_lifecycle`, `skyear_api`, `anchor`). Those paths are not crates in this repository. Creating them would be a new crate, which this program does not authorize. The lane file sets below are the existing files those names already are.

## Lane file sets

A lane may read anything. It may write only the files in its set. The other 34 cards are out of program and are not written by these lanes.

| Lane | May write |
|---|---|
| A — Core | `domains/execution/src/plan_runner.rs`, `domains/gateway/src/ticket_desk.rs`, `domains/execution/src/lifecycle.rs` |
| B — API | `domains/gateway/src/skyear_api.rs`, `domains/execution/src/model_path.rs` |
| C — Anchor/BTC | `domains/execution/src/anchor.rs`, `adapters/jsonrpc/src/venue.rs` |
| D — ADRs | `docs/adr/*.md`, `docs/grok-bot-connector.md` |

`docs/testnet-cycle.md` is N3's touch. It already satisfies the plan-only gate, so lane D does not write it.

## Lane order

A lane runs one card at a time and stops at the first blocked card. It does not skip ahead.

- A: P2 → P3 → P1 → B1 → X8 → X6 → P9 → P6 → X5
- B: B2 → P8 → P7 → V4 → V5
- C: X2 → X3 → X4 → P5
- D: WO-4 → X1 → N1 → N2 → N3 → N4 → P10 → P11 → P12

At Wave 0, P2 through P6, B2, P8, P7, V4, V5, X2, X3, X4, WO-4, X1, N1, N2, N3, P10, P11, and P12 are already landed on `4018093`. The open gates are X5, P5, and N4. Their blockers (X6, X1, and none) are landed, so none of those three is blocked.

Edit budget: one write per file per card, and at most two writes to the same file in a lane. X5, P5, and N4 are different files, so each is one write.

## DAG

`backlog.toml` has 61 cards. Every card has a file set of one to three paths and a gate. The `blocked_by` edges were checked for cycles when this file was written. There is no cycle. P12 lists ADR 0014 in its gate; that file is P11's touch, so P12 stays inside three files.

## Baseline churn

`git log --numstat -20` from `4018093` on `final-hardening`. The repository has 11 commits, not 20. Merge commits show no line change of their own.

| Commit | Files | Insertions | Deletions | Subject |
|---|---:|---:|---:|---|
| 4018093 | 21 | 1580 | 475 | Verify the hybrid operator seal and keep live send closed |
| f1103b0 | 0 | 0 | 0 | Merge pull request #3 |
| c5eb4f7 | 38 | 1966 | 130 | Close the online-directive gates without opening a live send |
| 69c06d3 | 0 | 0 | 0 | Merge pull request #2 |
| ab71eea | 0 | 0 | 0 | Merge origin/master into rev12-blocker-design |
| ecd33a1 | 45 | 3117 | 187 | Rev 12 architecture-blocker baseline |
| 7d93204 | 0 | 0 | 0 | Merge pull request #1 |
| 803b144 | 0 | 0 | 0 | Merge branch master into rev9-hardening |
| 86fcb44 | 10 | 740 | 160 | Rev 9 deadline, execveat probe, sandbox floor |
| 7c9096e | 1 | 96 | 96 | Update main.rs |
| ff5791c | 247 | 60086 | 0 | Initial tree: HTTPS codec and model-runner sandbox |

The hot files since c5eb4f7 are `plan_runner.rs`, `lifecycle.rs`, `ticket_desk.rs`, `skyear_api.rs`, `anchor.rs`, and `venue.rs`. Those are the lane sets above. `ff5791c` is the initial import and dominates the line count; it is not a signal to reopen those files.

`ADR_0010_SIGNED` and `TESTNET_CYCLE_RECORDED` are true. The observation file records the three spends. Mainnet send is the live runner after `SKYE_LIVE_CONFIRM=yes`. The no-argument desk still does not broadcast.
