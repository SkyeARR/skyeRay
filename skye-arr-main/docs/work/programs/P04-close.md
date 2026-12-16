# P04-close

```
program_id = "P04-close"
state      = "open"
closure    = "not entered"
```

This file replaces the previous PROGRAM CLOSURE block. The previous block treated a partial as closed, then froze the backlog, stopped sessions, and required an owner seal. That block is withdrawn.

## PROGRAM CLOSURE

Closure is a verification, not a freeze. It declares the 61-card hardening effort complete on the record. It does not stop work, freeze the backlog, prevent reopening, or forbid new sessions. Those are work-management rules, and they live in WORK MANAGEMENT, not here.

When closure may be entered. Only when every one of the 61 cards is done — meaning its DoD test fails when the guard is reverted, its gate output hash is recorded in `docs/work/status.toml`, and the DO NOT TOUCH list is intact. A card that is partial, blocked, or "done with a named blocker" does not count. If any card is partial, the program is not ready to close; work continues.

What closure is not. Closure does not:

- stop a lane, a session, or a wave — if the next card needs a session, one is launched;
- forbid reopening — if a card's gate did not actually pass, it is not done; it goes back to open and is worked until the gate passes;
- freeze `docs/work/backlog.toml` — the backlog is a live list; cards are added when the 61 are completed;
- archive the directive — if a correction is needed to finish the 61, it is made and recorded;
- block the next program — after the 61 close, the next program opens normally.

What closure is. All 61 cards done. For each card: the commit, the gate test name, and the gate output SHA-256. The flag state (`ADR_0010_SIGNED`, `TESTNET_CYCLE_RECORDED`) with timestamps and evidence. The `TestnetCycleRecord` if the cycle executed. The DO NOT TOUCH list intact. No owner signature is required for the 61-card hardening effort to be complete on the record.

## PR POLICY

The agent opens a pull request for every card or wave — one PR per change set, not one per commit. A direct commit is not a substitute. The PR is the record of what changed and why.

The agent self-merges the PR once the local gate passes: `cargo clippy -D warnings`, `cargo audit`, `cargo deny`, `cargo test --workspace --locked`, the card's guard-revert test, and `git diff --stat` limited to that card's file set. Owner merge is not required. Owner review is opt-in. GitHub Checks are not a gate while the account is billing-locked; the local gate hash in `docs/work/status.toml` is the evidence.

The PR description names the card id, the file set, the gate command and its output hash, and whether `ADR_0010_SIGNED` and `TESTNET_CYCLE_RECORDED` changed.

This section replaces any earlier rule that treated a branch commit as the record.

## Not entered

Closure is not entered. X5 links secp256k1 ECDSA and the Ethereum Keccak prehash. BIP-340 Schnorr still returns `AlgorithmUnlinked` because `aws-lc-rs` 1.19 has no Schnorr verify; no new crate was added. `ADR_0010_SIGNED` and `TESTNET_CYCLE_RECORDED` stay false: no testnet transaction was broadcast and no funding address was recorded. O4, C.2, C.3, and C.4 stay open for that reason, not because a signature artifact is outstanding. A partial does not count, so the 61-card effort is not complete and work continues.
