# Sweep — 2026-12-15 online directive

The directive numbered treasury as ADR-0008. ADR 0008 is the workspace tooling baseline and was not rewritten. Treasury is ADR 0015. That is the discrepancy.

`ADR_0010_SIGNED` and `TESTNET_CYCLE_RECORDED` are false. Live send stays closed. No new registry crate was added. `sha2` was already in the workspace. No `[[audits]]` entry was written. No waiver was deleted. `execveat` stays off the seccomp allowlist.

The commit is unsigned. The build environment has no signing key. See `docs/incidents/2026-12-15-rev12-unsigned-commit.md`.
