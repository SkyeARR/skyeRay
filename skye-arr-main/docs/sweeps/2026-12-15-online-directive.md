# Sweep — 2026-12-15 online directive

The online directive numbered treasury as ADR-0008. ADR 0008 is the workspace tooling baseline and was not rewritten. Treasury was then drafted as ADR 0015. The final directive assigns ADR 0015 to chain signatures. Treasury moved to ADR 0016. Both stay proposed. That is the discrepancy.

`ADR_0010_SIGNED` and `TESTNET_CYCLE_RECORDED` are false. Live send stays closed. No new registry crate was added. Chain verification uses `aws-lc-rs` 1.19, `ed25519-dalek` 2, and `sha3::Keccak256`, which were already in the lockfile. `k256` was not added. Schnorr and Ethereum Keccak-prehash ECDSA return `AlgorithmUnlinked`. No `[[audits]]` entry was written. No waiver was deleted. `execveat` stays off the seccomp allowlist.

The commit is unsigned. The build environment has no signing key. See `docs/incidents/2026-12-15-rev12-unsigned-commit.md`.
