#!/bin/sh
# Print cargo-vet status for every registry crate in Cargo.lock.
# --check exits non-zero when a registry crate has neither an exemption nor an audit.
# This does not certify anything. An exemption is a waiver, not an audit.
set -eu
cd "$(dirname "$0")/.."
exec python3 - "$@" << 'PY'
import sys
from pathlib import Path

check = "--check" in sys.argv[1:]
root = Path(".")
lock = (root / "Cargo.lock").read_text()
config = (root / "supply-chain/config.toml").read_text()
audits = (root / "supply-chain/audits.toml").read_text()

def blocks(text, prefix):
    found = {}
    name = None
    version = None
    criteria = None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(prefix):
            if name and version:
                found.setdefault(name, []).append((version, criteria or ""))
            raw = stripped[len(prefix):].strip().strip("[]")
            name = raw
            version = None
            criteria = None
            continue
        if name is None:
            continue
        if stripped.startswith("version"):
            version = stripped.split("=", 1)[1].strip().strip('"')
        elif stripped.startswith("criteria"):
            criteria = stripped.split("=", 1)[1].strip().strip('"')
    if name and version:
        found.setdefault(name, []).append((version, criteria or ""))
    return found

exemptions = blocks(config, "[[exemptions.")
audit_entries = blocks(audits, "[[audits.")

CRYPTO = ("argon", "chacha", "ed25519", "sha2", "sha3", "blake", "rustls", "aws-lc", "ring", "subtle", "zeroize", "poly1305", "aes-gcm", "digest", "crypto", "hmac", "hkdf", "password-hash", "signature")
NET = ("tokio", "hyper", "reqwest", "h2", "mio", "socket2", "webpki", "quinn", "native-tls", "rustls")
BUILD = ("-sys", "cc", "cmake", "bindgen", "libfuzzer")

def classify(name):
    tags = []
    low = name.lower()
    if any(tok in low for tok in CRYPTO):
        tags.append("cryptography")
    if any(tok in low for tok in NET):
        tags.append("networking")
    if any(tok in low for tok in BUILD) or low in {"libc", "nix", "seccompiler", "landlock"}:
        tags.append("unsafe-or-build-script")
    return ",".join(tags) if tags else "general"

packages = []
cur = {}
for line in lock.splitlines():
    stripped = line.strip()
    if stripped == "[[package]]":
        if cur.get("name") and cur.get("source", "").startswith("registry+"):
            packages.append(cur)
        cur = {}
        continue
    if "=" not in stripped or not cur and stripped.startswith("name") is False and "name" not in stripped:
        pass
    if stripped.startswith("name = "):
        cur["name"] = stripped.split("=", 1)[1].strip().strip('"')
    elif stripped.startswith("version = "):
        cur["version"] = stripped.split("=", 1)[1].strip().strip('"')
    elif stripped.startswith("source = "):
        cur["source"] = stripped.split("=", 1)[1].strip().strip('"')
if cur.get("name") and cur.get("source", "").startswith("registry+"):
    packages.append(cur)

missing = 0
print("crate\tversion\tstatus\tcriterion\tclass\treason")
for pkg in packages:
    name = pkg["name"]
    version = pkg.get("version", "")
    status = "missing"
    criterion = ""
    reason = "no waiver and no audit"
    for ver, crit in exemptions.get(name, []):
        if ver == version:
            status = "waiver"
            criterion = crit or "safe-to-deploy"
            reason = "exemption is not a certification"
            break
    for ver, crit in audit_entries.get(name, []):
        if ver == version:
            status = "audit"
            criterion = crit or "safe-to-deploy"
            reason = "imported or local audit"
            break
    if status == "missing":
        missing += 1
    if criterion == "":
        criterion = "safe-to-deploy" if status != "missing" else "unset"
    print(f"{name}\t{version}\t{status}\t{criterion}\t{classify(name)}\t{reason}")

print(f"# packages={len(packages)} missing={missing} waivers_are_not_audits=1", file=sys.stderr)
if check and missing:
    sys.exit(1)
PY
