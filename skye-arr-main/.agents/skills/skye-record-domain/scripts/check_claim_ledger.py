"""Validate the shared claim-ledger schema and child-claim closure rules.

The schema lives in aceverifyskill §4. This module does not fork it.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

COLUMNS = [
    "Claim_id", "Invariant (named state)", "Harness", "Authority (rev)",
    "Rung / tool", "Command", "Artifact (path + sha256)", "Bound / coverage",
    "Trace conformance", "Does not prove", "Child / disposition", "Status",
    "Extension",
]
STATUSES = {
    "VERIFIED", "MODEL_CHECKED", "MODEL_ONLY", "TESTED", "MUTATION_ONLY",
    "SPEC_SHALLOW", "UNVERIFIED", "ESTIMATE",
}
PROMOTED = {"VERIFIED", "MODEL_CHECKED", "TESTED"}
CHILD_RE = re.compile(r"\bchild:([A-Za-z0-9_.:-]+)")
SHA_RE = re.compile(r"\b[0-9a-f]{64}\b")
EXT_RE = re.compile(r"^ext:[a-z0-9-]+:[A-Za-z0-9_.:-]+$")


def parse_rows(markdown: str) -> list[dict[str, str]]:
    lines = [line.strip() for line in markdown.splitlines() if line.strip().startswith("|")]
    if len(lines) < 3:
        raise ValueError("claim ledger table not found")
    header = [c.strip() for c in lines[0].strip("|").split("|")]
    if header != COLUMNS:
        raise ValueError(f"columns mismatch: got {header}, expected {COLUMNS}")
    rows = []
    for line in lines[2:]:
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) != len(COLUMNS):
            raise ValueError("row column count mismatch")
        rows.append(dict(zip(COLUMNS, cells)))
    return rows


def validate(markdown: str) -> list[str]:
    try:
        rows = parse_rows(markdown)
    except ValueError as exc:
        return [str(exc)]
    errors: list[str] = []
    by_id = {r["Claim_id"]: r for r in rows}
    if len(by_id) != len(rows) or "" in by_id:
        errors.append("claim ids must be unique and non-empty")
    for row in rows:
        cid = row["Claim_id"]
        status = row["Status"]
        if status not in STATUSES:
            errors.append(f"{cid}: invalid status {status}")
        if not SHA_RE.search(row["Artifact (path + sha256)"]):
            errors.append(f"{cid}: artifact SHA-256 missing (hex 64 required)")
        gap = row["Does not prove"].strip().lower()
        disposition = row["Child / disposition"]
        extension = row["Extension"]
        if extension != "-" and not EXT_RE.match(extension):
            errors.append(f"{cid}: Extension must be '-' or ext:<module>:<token>")
        children = CHILD_RE.findall(disposition)
        if gap not in ("", "none", "none.") and not children:
            if not (disposition.startswith("scope-limit(out-of-scope-by-design)") and "operator-acceptance:" in disposition):
                errors.append(f"{cid}: unclassified does-not-prove gap lacks child or accepted scope limit")
        for child_id in children:
            child = by_id.get(child_id)
            if child is None:
                errors.append(f"{cid}: missing child claim {child_id}")
            elif status in PROMOTED and child["Status"] not in PROMOTED:
                errors.append(f"{cid}: promoted while child {child_id} is {child['Status']}")
    return errors


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python check_claim_ledger.py <ledger.md>")
    problems = validate(Path(sys.argv[1]).read_text(encoding="utf-8"))
    for problem in problems:
        print(problem)
    raise SystemExit(1 if problems else 0)
