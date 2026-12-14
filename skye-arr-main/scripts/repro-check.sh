#!/bin/sh
# Rebuild skye twice with a pinned toolchain and compare the bytes.
# Assumptions: Linux x86_64, rustc 1.99.0 (rust-toolchain.toml), Cargo.lock,
# SOURCE_DATE_EPOCH=1700000000, incremental off, debuginfo off, paths remapped
# to "skyeray". A match is a match on this machine. It is not a claim that a
# different OS or glibc will produce the same bytes.
set -eu
cd "$(dirname "$0")/.."
export SOURCE_DATE_EPOCH=1700000000
export CARGO_INCREMENTAL=0
export RUSTFLAGS="-C debuginfo=0 --remap-path-prefix=$(pwd)=skyeray"
rm -rf target/repro-a target/repro-b
CARGO_TARGET_DIR=target/repro-a cargo build --locked --release -p skye
CARGO_TARGET_DIR=target/repro-b cargo build --locked --release -p skye
cmp target/repro-a/release/skye target/repro-b/release/skye
sha256sum target/repro-a/release/skye | awk '{print $1}' > supply-chain/skye-release.sha256
echo "reproducible on this machine: $(cat supply-chain/skye-release.sha256)"
