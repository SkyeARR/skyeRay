#!/bin/sh
# Local stand-in for the security-gates workflow.
# Run from anywhere. The clippy gate is -D warnings on the signer, price,
# and RPC crates. cargo audit and cargo deny cover the workspace lockfile.
set -eu
cd "$(dirname "$0")/.."
cargo clippy -p port-signer -p port-price -p port-bundle -p adapter-signer -p adapter-price -p adapter-jsonrpc -p adapter-bundle --all-targets --locked -- -D warnings
cargo audit
cargo deny check
