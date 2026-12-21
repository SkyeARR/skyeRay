#!/bin/sh
# Fail when the committed SBOM does not match Cargo.lock.
set -eu
cd "$(dirname "$0")/.."
committed=supply-chain/skye-arr.cdx.json
status=supply-chain/sbom-status.txt
if [ ! -f "$committed" ]; then
  echo "SBOM is missing" >&2
  exit 1
fi
tmpdir=$(mktemp -d)
trap 'cp "$tmpdir/committed.json" "$committed" 2>/dev/null || true; cp "$tmpdir/status.txt" "$status" 2>/dev/null || true; rm -rf "$tmpdir"' EXIT
cp "$committed" "$tmpdir/committed.json"
if [ -f "$status" ]; then
  cp "$status" "$tmpdir/status.txt"
fi
sh scripts/sbom.sh >/dev/null
if ! cmp -s "$committed" "$tmpdir/committed.json"; then
  echo "SBOM does not match Cargo.lock" >&2
  exit 1
fi
echo "SBOM matches Cargo.lock"
