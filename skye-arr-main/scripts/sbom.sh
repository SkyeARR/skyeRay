#!/bin/sh
# SBOM from Cargo.lock. The provenance workflow attests this file with the binary.
# A missing lockfile is a failure. An external cyclonedx tool is optional and not required.
set -eu
cd "$(dirname "$0")/.."
mkdir -p supply-chain
out=supply-chain/skye-arr.cdx.json
note=supply-chain/sbom-status.txt
if [ ! -f Cargo.lock ]; then
  echo "Cargo.lock is missing; refusing to publish an unbound SBOM" > "$note"
  exit 1
fi
python3 - << 'PY'
import json
from pathlib import Path
lock = Path("Cargo.lock").read_text().splitlines()
components = []
cur = {}
def flush():
    if cur.get("name") and cur.get("version"):
        components.append({
            "type": "library",
            "name": cur["name"],
            "version": cur["version"],
            "purl": f"pkg:cargo/{cur['name']}@{cur['version']}",
        })
for line in lock:
    stripped = line.strip()
    if stripped == "[[package]]":
        flush()
        cur = {}
        continue
    if stripped.startswith("name = "):
        cur["name"] = stripped.split("=", 1)[1].strip().strip('"')
    elif stripped.startswith("version = "):
        cur["version"] = stripped.split("=", 1)[1].strip().strip('"')
flush()
doc = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "version": 1,
    "metadata": {
        "component": {
            "type": "application",
            "name": "skye-arr",
            "version": "workspace",
        }
    },
    "components": components,
}
Path("supply-chain/skye-arr.cdx.json").write_text(json.dumps(doc, indent=2) + "\n")
Path("supply-chain/sbom-status.txt").write_text(
    f"lockfile SBOM wrote supply-chain/skye-arr.cdx.json components={len(components)}\n"
    "This file is an input to actions/attest-build-provenance. It is not a cargo-vet certification.\n"
)
print(len(components))
PY
if [ ! -s "$out" ]; then
  echo "SBOM was not written" > "$note"
  exit 1
fi
exit 0
