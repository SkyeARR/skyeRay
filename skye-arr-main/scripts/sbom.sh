#!/bin/sh
# Best-effort SBOM. Failure is recorded and does not fail the caller.
set -u
cd "$(dirname "$0")/.."
mkdir -p supply-chain
out=supply-chain/skye-arr.cdx.json
note=supply-chain/sbom-status.txt
if command -v cargo-cyclonedx >/dev/null 2>&1; then
  if cargo cyclonedx --format json --output-file "$out"; then
    echo "cargo-cyclonedx wrote $out" > "$note"
    exit 0
  fi
fi
if command -v syft >/dev/null 2>&1; then
  if syft dir:. --exclude ./target -o cyclonedx-json="$out"; then
    echo "syft wrote $out" > "$note"
    exit 0
  fi
fi
echo "SBOM generation failed or no tool was installed. cargo vet is the supply-chain gate. This file is informational and is not a CI failure." > "$note"
exit 0
