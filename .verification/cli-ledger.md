# CLI split ledger

The logs named below are not in this clone. They were removed because the files carried test and watchdog output. The SHA-256 strings cannot be recomputed until the tests are run again. Do not restore those files. A new log stays out of git if it contains a host path, a key id, or a passphrase prompt. See [runbook.md](../runbook.md).

Record Domain harness claims are a separate register: `.verification/record-domain-ledger.md`. Do not merge those rows into this CLI table.

Policies accepted 2026-12-23: hard-exit legacy flags; `skyeray` is a third `[[bin]]`; `skyeray repro` execs `scripts/repro-check.sh`; `codebase-watchdog` stays and does not print a migration line.

Base before the move: `70c380b`. Red log `.verification/artifacts/cli-refactor.red.log` sha256 `fd534ce2e8bd4f6266b1bf7495fe452fd88aeabd9bdcfe028eba5a6765b8855c` exit 101 (19 failed, 1 passed).

Final suite `.verification/artifacts/cli-refactor.final.log` sha256 `b3ea026b94d94c07a58db954d59e12703ca548bf9644f2b12c93c8f719355999` exit 101. 18 passed, 2 failed.

Safety suite `.verification/artifacts/cli-safety.log` sha256 `7a6d21aa890fe7de0c3470ebe06c456589ab1ff0a9090c1aa083c53c3b1dc5d1`. 4 passed.

Mutants (source restored after each):

| Mutant | Test | Result |
| --- | --- | --- |
| `owner_sig_ok` returns true | `skye_run_live_requires_owner_sig` | killed, exit 101 |
| legacy flag calls `legacy_desk` | `old_flags_do_not_keep_silent_behaviour` | killed, exit 101 |
| `PaperStrategy` returns `Send` | `paper_holds_even_when_gates_are_clear` | killed, exit 101 |
| `set_default` overwrites the caller | `skyeray_build_sets_repro_env_unless_the_caller_did` | killed, exit 101 |
| `fmt` argv drops `--check` | `skyeray_fmt_checks_and_does_not_rewrite` | killed, argv missing `--check` |

Log: `.verification/artifacts/cli-mutants.log` sha256 `2ae574e6ea4ee26c62e5fc11f99b18227b7ec6ff3cff3bbca845c66bea8dd3a0`.

Trace: `cli::tests::skye_and_ray_parse_as_different_commands` parses `run --live` as `SkyeCmd::Run { live: true }` and `trade` as `RayCmd::Trade`. Lib suite on the intermediate green run: 39 passed.

| Claim_id | Falsifier now | Disposition | Status |
| --- | --- | --- | --- |
| skye-live-owner-sig | pass; short hex must contain `at least 32 bytes`; low credit must contain `journal credit` | none | TESTED |
| flag-migration | pass; 11 flags exit nonzero and name the new form | none | TESTED |
| skyeray-build-env | pass; unset defaults and caller overrides both observed via the fake `cargo` | none | TESTED |
| skyeray-fmt-check | pass. Mutant `fmt` argv drops `--check` killed again after the dispatch move, exit 101 | none | TESTED |
| single-run-loop | pass; paper `Send` mutant killed in the unit harness | none | TESTED |
| skye-trade-vs-ray-trade | fail. Gates pass, then `signer refused: hsm://desk/signer token is not open`. Ray is not reached | scope-limit(external-reality: HSM token is not open here). Operator 2026-12-23: "I pre-authorised everything" | UNVERIFIED |
| skye-live-landlock | pass. Mutant deletes `probe_landlock`; `landlock-boot.json` missing; exit 101 | none | TESTED |
| readonly-no-dial | pass. Mutant prints `dial=1` from `usdc-quote`; exit 101 | none | TESTED |
| no-arg-default | pass. Mutant labels paper `strategy=live`; bare ray fails; exit 101 | none | TESTED |
| two-trees | pass. Same mutant; `ray run --help` no longer names paper; exit 101 | none | TESTED |
| skyeray-watchdog | pass. Mutant returns 0 without exec; help text misses `out-dir`; exit 101 | none | TESTED |
| moved-flags-preserve-effect | pass. Mutant drops `mode=DryRun`; exit 101 | none | TESTED |
| skyeray-build-exit | pass. Mutant forces cargo status 0; wanted 7; exit 101 | none | TESTED |
| skyeray-lint-strict | pass. Mutant changes `-D` to `-W`; exit 101 | none | TESTED |
| skyeray-locked | pass. Mutant drops `--locked` from `check`; exit 101 | none | TESTED |
| skyeray-watchdog-keygen | fail. `landlock: ENOSYS: CONFIG_SECURITY_LANDLOCK is not enabled`. No key files | scope-limit(needs-tool:CONFIG_SECURITY_LANDLOCK). Operator 2026-12-23: "I pre-authorised everything" | UNVERIFIED |
| skyeray-watchdog-check | pass on a missing public key. A sealed tree was not produced | scope-limit(needs-tool:CONFIG_SECURITY_LANDLOCK). Same acceptance | UNVERIFIED |
| skyeray-watchdog-watch | pass because the missing key exits nonzero. Interval tamper of a sealed tree was not run | scope-limit(needs-tool:CONFIG_SECURITY_LANDLOCK). Same acceptance | UNVERIFIED |
| one-owner | pass. One owner name arms a clear tri-leg seal. One unexpired fingerprint admits an HSM sign. A missing owner still holds. Re-adding a pair setting fails `the_tree_does_not_name_a_second_approver`. | none | TESTED |
| skyeray-no-network | pass. Mutant connects to `127.0.0.1:1`; strace shows `socket(` and `connect(`; exit 101 | none | TESTED |
| skyeray-old-name | pass. Mutant `process::exit(2)` before parse; exit 101. No migration line, per the acceptance | none | TESTED |
| ray-english-paper | `ray trade`, `do not send`, `SKYE BUY` print `strategy=paper`, `broadcast=0`, `signed=0`. Mutant prints `sent_attempts=1`; exit 101 | none | TESTED |
| ray-english-refuse | `go live` exits 2 and prints `does not broadcast`. Mutant calls `paper_hold`; exit 101 | none | TESTED |
| skyeray-english-fmt | `check the format` execs `fmt --check`, not `check`. Mutant maps the sentence to `check`; exit 101 | none | TESTED |
| skyeray-english-watch | `watch the code` reaches `codebase-watchdog` help (`keygen`). Mutant drops the sentence; exit 101 | none | TESTED |
| skyeray-english-no-trade | `go live` exits 2 and prints `does not trade`. Mutant returns 0; exit 101 | none | TESTED |

`skyeray repro` execs `scripts/repro-check.sh`. No falsifier ran the double release build. That command is not one of the claims and is not TESTED.

## English sentences (2026-12-23)

Authority is `commands::sentence` in [commands.rs](skye-arr-main/bins/skye/src/commands.rs). One line, punctuation stripped, case folded.

| Words | skye | ray | skyeray |
| --- | --- | --- | --- |
| `SKYE RUN` / `RAY RUN` | resident desk, unchanged | paper hold | exit 2, `does not trade` |
| `SKYE/RAY TRADE`, `BUY`, `SELL` | live desk, unchanged | paper hold, `broadcast=0`, `signed=0` | exit 2, `does not trade` |
| `do not send`, `stay offline` | hold, then the resident default | paper hold | exit 2, `does not trade` |
| `go live`, `send it`, `broadcast now` | exit 2, not a sentence | exit 2, `does not broadcast` | exit 2, `does not trade` |
| `quote usdc`, `how is the desk`, `balance`, `check` | the existing flag exit | the same exit | exit 2, `does not trade` |
| `build the tree`, `check the format`, `watch the code`, `run the tests`, `reproduce the build` | exit 2, `use skyeray <verb>` | exit 2, `use skyeray <verb>` | that one `skyeray` verb |

A single known `skyeray` word is still the verb. `skyeray watchdog ...` still forwards the rest of the argv. Any other multi-word line is a sentence.

Red: `.verification/artifacts/english.red.log` sha256 `4bf998642730266e4f007ce4a5fb0b09a275cab60145ad4db0f219b3c34ed4b9` exit 101, 5 failed.
Green: `.verification/artifacts/english.green.log` sha256 `20398832af8390fc0c19c29ec00de541a8a13c24d17ec5f8b9c39d098d9b2495` exit 0, 5 passed.
Mutants: `.verification/artifacts/english-mutants.log` sha256 `493214d801294524e03efb8de281071d2cc3e505a5c350eefbcb9550084a8eca` and `.verification/artifacts/english-mutants-tail.log` sha256 `ff41c2d1b3983ce6fa81515d62d70721af5454b0f7fdbd577dee58b8495947f7`. Every mutant exit 101. Source restored after each.
Final falsifier: `.verification/artifacts/english.final.log` sha256 `d299524cf5bfdafa5a0e11c3aa08e767822eace6babd07c23939a998b23352d8` exit 101. 23 passed, 2 failed. The two failures are the HSM trade and the Landlock keygen, both scope-limited above.
Safety: `.verification/artifacts/english-safety.log` sha256 `dd03a5cc5440b9ac926e6c4f53ab0b7f6f6f58dbade1f28af3c993942814ae62` exit 0. 4 passed.

DONE[closed=21/25; gaps_open=0; scope_limits=4]

## Lowercase commands (2026-12-23, operator correction)

The run section of the README is no longer the uppercase sketch. The form to type is lowercase. Each line in `skye help` names the effect. `phrases.toml` carries the same description in the second field.

The unopened token on this sandbox is not a reason to stop. `skyeray watchdog keygen` writes `default.key` and `default.pub`, and running it again rotates that key. The operator does that on the machine that holds the key. The two failing falsifiers stay UNVERIFIED because this sandbox has no token and no Landlock.

| Claim_id | Falsifier now | Disposition | Status |
| --- | --- | --- | --- |
| lowercase-help | `skye help`, `ray help`, and `skyeray help` exit 0 and contain the buy line and the keygen rotate line. No `SKYE ` or `RAY `. Mutant deletes the buy line; exit 101 | none | TESTED |
| lowercase-ray-side | `ray buy`, `ray sell`, and `ray hold` print `strategy=paper`, `broadcast=0`, `signed=0`. Mutant maps `buy` to `RefuseLive`; `ray buy` exits 2; exit 101 | none | TESTED |

Red `.verification/artifacts/lowercase.red.log` sha256 `4fca83df763f4a442112951c7d069db2027552f29016470776e359fbee0fabf5` exit 101, 2 failed.
Final `.verification/artifacts/lowercase.final.log` sha256 `529de4e337f531399caa0578fb8dfea5fe503c5b73ba5521ea49c9fec1262d10` exit 101. 25 passed, 2 failed. Those two are the same HSM and Landlock rows above.
Safety `.verification/artifacts/lowercase-safety.log` sha256 `b7c5b38571c2125a177e50590d21b96775de45b56f1f9d5aa44787021f2468ce` exit 0. 4 passed.

DONE[closed=23/27; gaps_open=0; scope_limits=4]
