# ADR 0004 — Sandbox coverage

* Status: accepted 2026-12-18 by SkyeARR
* Date: 2026-12-15
* Deciders: SkyeARR (owner). Accepted.

## Context

Sandbox posture is asymmetric. `check`/`watch` and `--dry-run`/`--live`/`--confine-self-test` are confined; the no-argument desk is not; `keygen`, `trap`, and `baseline` are not sandboxed.

Landlock's threat model does not cover resources passed into the sandbox from outside, and it does not filter syscall arguments. Inherited descriptors stay a seccomp and `close_fds_from` problem. A path policy does not replace that.

## Decision

The floor table records four additional Landlock probes: `no-arg-skye`, `keygen`, `trap`, and `baseline`. Each expects `EACCES` on a path the prove ruleset does not grant.

Minimum path sets, when those commands are confined:

| Command | May touch | Must not touch |
| :--- | :--- | :--- |
| no-argument `skye` | its own binary, stdout/stderr, nothing else | key dirs, `/etc`, venue sockets |
| `keygen` | the key directory the operator names, mode `0700` | the rest of the filesystem |
| `trap` | the journal directory | key material, `/bin/sh` |
| `baseline` | the tree being hashed, read-only | writes outside the baseline file |

`--prove` runs the probes. A unit test fails when errno 0 (ruleset removed, open succeeded) is treated as a pass. `execveat` stays off the seccomp allowlist.

SkyeRay is at the process layer of the boundary ladder (hardware > VM > microVM > gVisor > container > process > runtime). It does not claim container, gVisor, or microVM isolation. `policy/sandbox-floor.json` says so.

Rejected: wrapping the desk in a container and calling that the sandbox. A container is a different layer, and this tree has no container runtime to test.

Rejected: granting `/` read-only so the probes go green. That is not a minimum path set.

Advanced raise: the four commands are rows in the machine-checked floor, not a comment that they are "not sandboxed yet".

## Consequences

`--prove` fails if those opens succeed. `keygen`, `trap`, and `baseline` enter `restrict_self` on the directory the operator named. The no-argument desk enters a read-only ruleset for its own binary. A kernel that returns `ENOSYS` lets that closed pass continue and refuses the three operator commands.

## Open questions

Answered by the owner:

* No-argument `skye` does not enter the trading ruleset. A kernel that returns `ENOSYS` for Landlock must not be forced into `restrict_self`, or the closed pass exits non-zero. The floor row stays a probe.
* The `keygen` grant is `SKYE_KEY_DIR` only.
