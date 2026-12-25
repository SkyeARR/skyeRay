# Agent skills

Unpacked skills live in `.agents/skills/<name>/`. The directory name matches the YAML `name`. Any loader that reads `SKILL.md` can use that directory. Nothing in this tree selects a model vendor.

`.agents/packages/<name>.skill` is a zip of the matching directory, for an installer that wants one file. The unpacked directory is the source of truth. Rebuild the zip from the directory. Do not edit the zip in place.

`scripts/selftest.py` resolves `assets/` as a sibling of `scripts/` under the skill directory. Do not move `assets/` out from under `skye-record-domain/`.

Claim ledgers stay at the repository root `.verification/`, beside `cli-ledger.md`. `check_claim_ledger.py` is run with that path from the repository root, not from inside the skill directory.
