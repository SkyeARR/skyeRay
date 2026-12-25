# Packages

These directories are custom packages. They run with local or cloud models, in a terminal or in another dashboard. They are not tied to one editor. Each package's frontmatter is only `name` and `description`. The description says what the package is.

Unpacked packages live in `.agents/skills/<name>/`. The directory name matches the YAML `name`. A loader that reads `SKILL.md` can use that directory.

`.agents/packages/<name>.skill` is a zip of the matching directory, for an installer that wants one file. The unpacked directory is the source of truth. Rebuild the zip from the directory. Do not edit the zip in place.

`scripts/selftest.py` resolves `assets/` as a sibling of `scripts/` under `skye-record-domain/`. Do not move `assets/`.

Claim ledgers use the 13 columns in `aceverifyskill` §4, including `Extension`. They stay at the repository root `.verification/`, beside `cli-ledger.md`. Run `check_claim_ledger.py` from the repository root. Do not fork the checker per module.
