# CLI split ledger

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
| skyeray-fmt-check | pass; `--check` present and the dirty file is unchanged | none | TESTED |
| single-run-loop | pass; paper `Send` mutant killed in the unit harness | none | TESTED |
| skye-trade-vs-ray-trade | fail. Gates pass, then `signer refused: hsm://desk/signer token is not open`. Ray is not reached by this failure. | gap(skye-trade-vs-ray-trade.hsm-open) | UNVERIFIED |
| skye-live-landlock | pass. `landlock-boot.json` is written. Mutant not run. | gap(skye-live-landlock.mutant) | UNVERIFIED |
| readonly-no-dial | pass. Mutant not run. | gap(readonly-no-dial.mutant) | UNVERIFIED |
| no-arg-default | pass. Mutant not run. | gap(no-arg-default.mutant) | UNVERIFIED |
| two-trees | pass. Mutant not run. | gap(two-trees.mutant) | UNVERIFIED |
| skyeray-watchdog | pass (`keygen --help` exits 0). Mutant not run. | gap(skyeray-watchdog.mutant) | UNVERIFIED |
| moved-flags-preserve-effect | pass. Mutant not run. | gap(moved-flags-preserve-effect.mutant) | UNVERIFIED |
| skyeray-build-exit | pass. Mutant not run. | gap(skyeray-build-exit.mutant) | UNVERIFIED |
| skyeray-lint-strict | pass. Fake argv contains the clippy words. Mutant not run. | gap(skyeray-lint-strict.mutant) | UNVERIFIED |
| skyeray-locked | pass. Mutant not run. | gap(skyeray-locked.mutant) | UNVERIFIED |
| skyeray-watchdog-keygen | fail. `codebase-watchdog` exits 2: `landlock: ENOSYS: CONFIG_SECURITY_LANDLOCK is not enabled`. No key files. | gap(skyeray-watchdog-keygen.landlock) | UNVERIFIED |
| skyeray-watchdog-check | pass on a missing public key, which is not a sealed-tree tamper. Keygen cannot seal on this kernel. | gap(skyeray-watchdog-check.sealed-tamper) | UNVERIFIED |
| skyeray-watchdog-watch | pass because the missing key exits nonzero. Interval tamper of a sealed tree was not run. | gap(skyeray-watchdog-watch.sealed-tamper) | UNVERIFIED |
| skyeray-no-network | pass with `/usr/local/bin/strace` 6.1, no `socket(` or `connect(` on the enumerated commands. Mutant not run. | gap(skyeray-no-network.mutant) | UNVERIFIED |
| skyeray-old-name | pass. `codebase-watchdog --help` exits 0. No migration line, per the acceptance. Mutant not run. | gap(skyeray-old-name.mutant) | UNVERIFIED |

`skyeray repro` execs `scripts/repro-check.sh`. No falsifier ran the double release build. That command is not one of the 20 claims and is not TESTED.

The HSM refusal and the Landlock `ENOSYS` are outside this tree. They were not patched around.
