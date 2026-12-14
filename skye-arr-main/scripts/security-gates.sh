#!/bin/sh
# Security gates. SBOM is best-effort and does not fail this script.
set -eu
cd "$(dirname "$0")/.."
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo audit
cargo deny check
cargo vet
sh scripts/repro-check.sh
sh scripts/sbom.sh
