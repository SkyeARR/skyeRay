# ADR 0008 — Workspace tooling baseline

* Status: accepted 2026-12-18 by SkyeARR
* Date: 2026-12-15
* Deciders: SkyeARR (owner). Accepted.

## Context

Before this change the root workflows pinned actions by tag (`@v4`, `@stable`), CodeQL contained an unused Helmfile snippet in comments, jobs did not set `persist-credentials: false`, and the SBOM job was non-blocking. `unsafe_code = "forbid"` was already set in `[workspace.lints]` for crates that opt in. `landlock-abi` did not opt in, because it contains scoped `unsafe`. There was no Scorecard SARIF, no SLSA provenance, no nextest profile, and no mutation job. Signed commits were not required by a hook.

## Decision

The bar, and what this branch does:

| Bar | This branch |
| :--- | :--- |
| `permissions: {}` at workflow scope, per-job elevation | Met for every root workflow |
| Actions pinned by full commit SHA | Met |
| `persist-credentials: false` on checkouts that do not push | Met. No job pushes. |
| No `pull_request_target` checkout of PR code | Met. Scorecard runs on `master` and a schedule, not on pull requests. |
| CodeQL for languages present, SARIF | Rust and Actions. `security-extended`. |
| `cargo-deny` advisories, bans, licenses, sources | Met in `security-gates` |
| `cargo-audit` | Met |
| Secret scanning and push protection | Workflow runs gitleaks. GitHub-native scanning is a repository setting the owner enables; see the incident if the API call is refused. |
| SLSA Build L2 | `build.yml` builds `--locked` with `rust-toolchain.toml` channel 1.99.0 and `actions/attest-build-provenance` (Sigstore keyless, Rekor). |
| SLSA Build L3 | Not claimed. `release.yml` calls `build.yml` via `workflow_call`, which is the shape, but a GitHub-hosted runner is not an isolated builder. |
| `[workspace.lints]` and clippy `-D warnings` | Already present. Clippy job kept, and it also builds `--features kms`. |
| `unsafe_code` | Workspace stays `forbid` for opted-in crates. `forbid` cannot be relaxed by `#[allow]`. `landlock-abi` is the dedicated syscall crate and sets `unsafe_code = "deny"` so its scoped allows compile. Moving that `unsafe` into a "safe alternative" was rejected: `landlock_create_ruleset`, `fork`, and `execveat` have no safe wrapper in this tree. |
| `cargo-nextest` | Test job. Profile `ci` in `.config/nextest.toml`. |
| `cargo-mutants --in-diff` | Scheduled and on pull requests, report-only, file `plan_runner.rs`. |
| Fuzzing | Already present for RPC, price, manifest, and prompt parsers. CI checks the files exist. Nightly libFuzzer is not the default job. |
| Signed commits | SSH signing is the default we document, because GitHub marks it Verified. gitsign is keyless and GitHub does not mark it Verified, so it is not the default. The hook refuses a commit when `commit.gpgsign` is not true. This environment has no signing key; the incident records the unsigned push. |

Rejected: `pull_request_target` for Scorecard. That checks out PR code with a privileged token.

Rejected: weakening workspace `forbid` to `deny` so every crate can hide an `allow`. One crate with `deny` is the smaller hole.

Advanced raise: tag pins and a best-effort SBOM are no longer the stopping point. Provenance is L2, stated as L2, not as L3.

## Consequences

CI is slower (nextest install, deny, audit, vet, mutants). A red mutants job does not fail the workflow (`continue-on-error`). A red clippy or vet job does.

## Open questions

Answered by the owner:

* Unsigned agent commits stay until an SSH signing key is provisioned. Required signatures are a repository setting. This acceptance does not add a hook that rejects unsigned commits.
* GitHub-hosted Sigstore attestation at SLSA Build L2 is enough. L3 is not claimed.

## Amendment (pointer only)

This ADR is the workspace tooling baseline. It does not define treasury. The treasury function is [ADR 0016](0016-treasury-and-funding.md). Accepting 0008 does not accept 0016.
