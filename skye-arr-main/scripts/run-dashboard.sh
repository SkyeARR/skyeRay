#!/usr/bin/env bash
# run-dashboard.sh - start the read-only SkyeRay dashboard on 127.0.0.1.
#
# Runs `skye dashboard` only. It never runs no-argument `skye` (the live desk),
# and it never signs, broadcasts, approves, or decrypts anything.
#
# Usage:
#   scripts/run-dashboard.sh                 # build if needed, start on 127.0.0.1:8741
#   scripts/run-dashboard.sh --fixture       # also create/refresh a labeled FIXTURE record ledger
#   SKYE_RECORD_ROOT=/path/to/ledger scripts/run-dashboard.sh
#
# Env (all optional, passed through to `skye dashboard`):
#   SKYE_DASHBOARD_PORT      loopback port (default 8741; the bind address is fixed to 127.0.0.1)
#   SKYE_DASHBOARD_NO_OPEN=1 do not call xdg-open; copy the printed URL yourself
#   SKYE_RECORD_ROOT         skye-record ledger root (the dir holding entries/ and HEAD.json)
#   SKYE_DASHBOARD_REPO      git checkout for the git lane (default: the repo containing the binary)
#   SKYE_DASHBOARD_GIT       absolute git binary, or "off" to disable the git lane
#   SKYE_DASHBOARD_STALE_MS  age after which a record is drawn stale (default 60000)
#   SKYE_APPROVAL_DIR        approval book directory (read for display)
#   SKYE_OFFLINE=1           recommended; the dashboard makes no outbound calls either way
#
# The printed URL carries a one-time session token after '#'. Treat it like a
# password: do not paste it into tickets or logs.
set -euo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
cd "$HERE"
BIN="$HERE/target/debug/skye"

if [ "${1:-}" = "--fixture" ]; then
  shift
  ROOT="${SKYE_FIXTURE_ROOT:-$HOME/.cache/skye-dashboard-fixture}"
  python3 scripts/dashboard-record-fixture.py --root "$ROOT" >&2
  export SKYE_RECORD_ROOT="$ROOT/ledger"
  echo "run-dashboard: record lane uses FIXTURE ledger $SKYE_RECORD_ROOT" >&2
fi

if [ ! -x "$BIN" ] || [ -n "$(find bins/skye/src bins/skye/dashboard bins/skye/dashboard.html -newer "$BIN" -print -quit 2>/dev/null)" ]; then
  echo "run-dashboard: building skye (cargo build -p skye --locked)" >&2
  # Assets are compiled in with include_bytes!, so a stale incremental cache can
  # serve old files; a non-incremental build avoids that.
  CARGO_INCREMENTAL=0 cargo build -p skye --locked >&2
fi

export SKYE_OFFLINE="${SKYE_OFFLINE:-1}"
exec "$BIN" dashboard
