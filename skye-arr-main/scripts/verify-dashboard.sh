#!/usr/bin/env bash
# verify-dashboard.sh - prove the SkyeRay dashboard's security and data claims.
#
# This is read-only. It never signs, broadcasts, approves, or decrypts.
# It starts `skye dashboard` under strace on a spare loopback port, then checks:
#   1. the listener is bound to 127.0.0.1 only (ss)
#   2. no session token gives 401, and a foreign Host header gives 403
#   3. the CSP header is strict (default-src 'self', no 'unsafe-inline')
#   4. API bodies contain no secret markers or ciphertext fields
#   5. every chain_link hash event matches its source file on disk
#   6. the process made no outbound network connect (strace)
#   7. optional: the Playwright browser capture (VERIFY_BROWSER=1)
#
# The session token is never printed; evidence files show <REDACTED>.
set -uo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
cd "$HERE"
PORT="${VERIFY_PORT:-8749}"
EV="${EVIDENCE_DIR:-$HERE/evidence/dashboard/verify}"
PY="${PYTHON:-python3}"
BIN="$HERE/target/debug/skye"
mkdir -p "$EV"
FAIL=0
pass() { printf 'PASS %s\n' "$1" | tee -a "$EV/summary.txt"; }
fail() { printf 'FAIL %s\n' "$1" | tee -a "$EV/summary.txt"; FAIL=1; }
note() { printf 'NOTE %s\n' "$1" | tee -a "$EV/summary.txt"; }
: > "$EV/summary.txt"

if [ ! -x "$BIN" ]; then
  note "building skye (cargo build -p skye --locked)"
  CARGO_INCREMENTAL=0 cargo build -p skye --locked >"$EV/build.log" 2>&1 || { fail "build"; exit 1; }
fi

if ss -ltn "sport = :$PORT" | grep -q LISTEN; then
  fail "port $PORT already in use; set VERIFY_PORT"; exit 1
fi

OUT="$EV/.server.out"; ERR="$EV/server.err"
command -v strace >/dev/null || { fail "strace not installed"; exit 1; }
[ -n "${VERIFY_GIT:-}" ] && export SKYE_DASHBOARD_GIT="$VERIFY_GIT" && note "git lane uses $VERIFY_GIT"
SKYE_DASHBOARD_NO_OPEN=1 SKYE_DASHBOARD_PORT="$PORT" SKYE_OFFLINE=1 \
  strace -f -qq -s 160 -e trace=execve,connect,bind,listen -o "$EV/strace.raw" \
  "$BIN" dashboard >"$OUT" 2>"$ERR" &
SPID=$!
CPID=$SPID
cleanup() { kill "$CPID" "$SPID" 2>/dev/null; wait "$SPID" 2>/dev/null; rm -f "$OUT"; }
trap cleanup EXIT

for _ in $(seq 1 100); do grep -q '^dashboard=' "$OUT" 2>/dev/null && break; sleep 0.2; done
URL="$(grep -o '^dashboard=.*' "$OUT" | head -1 | cut -d= -f2-)"
[ -n "$URL" ] || { fail "dashboard did not print its URL"; cat "$ERR"; exit 1; }
TOKEN="${URL##*token=}"
BASE="http://127.0.0.1:$PORT"
sed "s/$TOKEN/<REDACTED>/g" "$OUT" > "$EV/server.out.redacted"
AUTH=(-H "Authorization: Bearer $TOKEN")

sleep 0.5
CPID="$(pgrep -P "$SPID" -f 'skye dashboard' | head -1)"; CPID="${CPID:-$SPID}"
ss -ltnpH 2>/dev/null | grep -E "pid=($SPID|$CPID)," > "$EV/ss.txt" || true
ss -ltnH "sport = :$PORT" > "$EV/ss-port.txt"
if [ -s "$EV/ss-port.txt" ] && ! awk '{print $4}' "$EV/ss-port.txt" | grep -vq "^127\.0\.0\.1:$PORT$"; then
  pass "listener bound to 127.0.0.1:$PORT only"
else fail "listener not loopback-only (see ss-port.txt)"; fi
if ss -ltnH | awk '{print $4}' | grep -Eq "^(0\.0\.0\.0|\*|\[::\]):$PORT$"; then fail "wildcard bind on $PORT"; fi

c() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
[ "$(c "$BASE/api/v1/health")" = 401 ] && pass "no token -> 401" || fail "no token not refused"
[ "$(c -H 'Authorization: Bearer wrong' "$BASE/api/v1/health")" = 401 ] && pass "wrong token -> 401" || fail "wrong token not refused"
[ "$(c "${AUTH[@]}" -H 'Host: evil.example' "$BASE/api/v1/health")" = 403 ] && pass "foreign Host -> 403" || fail "foreign Host not refused"
[ "$(c "${AUTH[@]}" "$BASE/api/v1/health")" = 200 ] && pass "token -> 200" || fail "token request failed"

curl -s -D "$EV/headers.txt" -o /dev/null "$BASE/" >/dev/null
CSP="$(grep -i '^content-security-policy:' "$EV/headers.txt" | tr -d '\r')"
if echo "$CSP" | grep -q "default-src 'self'" && ! echo "$CSP" | grep -q "unsafe-inline" && ! echo "$CSP" | grep -Eq 'https?://'; then
  pass "CSP strict: ${CSP#*: }"
else fail "CSP weak: $CSP"; fi

for ep in health snapshot ledger ticks/1 desk; do
  curl -s "${AUTH[@]}" "$BASE/api/v1/$ep" > "$EV/api-${ep//\//-}.json"
done
timeout 8 curl -s -N "${AUTH[@]}" "$BASE/api/v1/hashstream?since=0" > "$EV/hashstream.sse" || true
curl -s "${AUTH[@]}" "$BASE/" > "$EV/index.html"
for a in app.js tunnel.js flat.js dom.js app.css; do curl -s "${AUTH[@]}" "$BASE/assets/$a"; done > "$EV/assets.concat"
MARKERS='SECRET_MARKER|test-owner-token|1111111111111111|ciphertext_hex|wrapped_dek|nonce_hex|BEGIN [A-Z ]*PRIVATE KEY|SKYE_PIN|passphrase='
HITS="$(cat "$EV"/api-*.json "$EV/hashstream.sse" "$EV/index.html" | grep -Eo "$MARKERS" | sort | uniq -c || true)"
if [ -z "$HITS" ] && ! grep -qF "$TOKEN" "$EV"/api-*.json "$EV/hashstream.sse" "$EV/index.html" "$EV/assets.concat"; then
  pass "no secret markers or session token in API, stream, or page"
else fail "secret markers found: $HITS"; fi
if grep -Eq 'https?://[a-z0-9.-]+' "$EV/index.html"; then fail "page references a remote URL"; else pass "page has no remote URLs"; fi

"$PY" - "$EV/hashstream.sse" "$EV/hash-crosscheck.txt" "$HERE" <<'PY'
import hashlib, json, sys, pathlib
sse, out, repo = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
events = [json.loads(l[6:]) for l in open(sse) if l.startswith('data: ')]
links = [e for e in events if e.get('type') == 'chain_link']
lines, bad, root = [], 0, None
required = ('type', 'source', 'ts_ms', 'hashes', 'redaction')
for e in links:
    miss = [k for k in required if k not in e] + ([] if ('tick_id' in e or 'job_id' in e) else ['tick_id|job_id'])
    h = {x['role']: x['value'] for x in e['hashes']}
    p = pathlib.Path(e['source']); root = p.parent.parent
    raw = p.read_bytes(); fsha = hashlib.sha256(raw).hexdigest()
    stored = json.loads(raw).get('entry_hash')
    ok = not miss and fsha == h.get('file_sha256') and stored == h.get('entry_hash') == h.get('recomputed')
    bad += not ok
    lines.append(f"{'ok ' if ok else 'BAD'} tick={e.get('tick_id')} label={e.get('label')} entry={h.get('entry_hash','')[:8]}..{h.get('entry_hash','')[-4:]} file_sha256={fsha[:8]}.. src={p}" + (f" missing={miss}" if miss else ''))
if root is not None:
    head = json.loads((root / 'HEAD.json').read_text())
    last = max(links, key=lambda e: e['tick_id'])
    hh = {x['role']: x['value'] for x in last['hashes']}
    okh = head['tick_id'] == last['tick_id'] and head['entry_hash'] == hh['entry_hash']
    bad += not okh
    lines.append(f"{'ok ' if okh else 'BAD'} HEAD.json tick={head['tick_id']} matches newest stream event")
    lines.append(f"label marker FIXTURE file present: {(root / 'FIXTURE').exists()}")
    skill = repo / '.agents/skills/skye-record-domain/scripts'
    if (skill / 'ledger_core.py').exists():
        sys.path.insert(0, str(skill))
        import ledger_core
        v = ledger_core.Ledger(root, allow_non_zfs_for_tests=True).verify_chain(1, head['tick_id'])
        bad += not v
        lines.append(f"{'ok ' if v else 'BAD'} ledger_core.Ledger.verify_chain(1, {head['tick_id']}) = {v}")
jobs = [e for e in events if e.get('type') in ('file_hash', 'job_done') or str(e.get('job_id', '')).startswith('sweep')]
lines.append(f"events: {len(events)} total, {len(links)} chain_link, {len(jobs)} sweep")
open(out, 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines[-4:]))
sys.exit(1 if bad or not links else 0)
PY
case $? in
  0) pass "hash events match source files (hash-crosscheck.txt)";;
  *) if grep -q 'chain_link' "$EV/hashstream.sse"; then fail "hash cross-check (hash-crosscheck.txt)"; else note "BLOCKED: no record ledger (set SKYE_RECORD_ROOT); chain cross-check skipped"; fi;;
esac

if [ "${VERIFY_BROWSER:-0}" = 1 ]; then
  if "$PY" scripts/dashboard-capture.py --url-file "$OUT" --out "$EV/browser" --server-pid "$CPID" > "$EV/browser.log" 2>&1; then
    pass "browser capture (browser/capture-report.json)"
  else fail "browser capture (browser.log)"; fi
fi

kill "$CPID" 2>/dev/null; sleep 0.5; kill "$SPID" 2>/dev/null; wait "$SPID" 2>/dev/null; trap - EXIT; rm -f "$OUT"
grep -E 'connect\(|bind\(|listen\(' "$EV/strace.raw" > "$EV/strace-network.txt" || true
grep 'execve(' "$EV/strace.raw" | grep -v ENOENT | sed -E 's/, 0x[0-9a-f]+ \/\*.*//' > "$EV/strace-exec.txt" || true
OUTBOUND="$(grep 'connect(' "$EV/strace-network.txt" | grep -E 'AF_INET6?' | grep -vE 'inet_addr\("127\.0\.0\.1"\)|inet_pton\(AF_INET6, "::1"' || true)"
BINDS="$(grep 'bind(' "$EV/strace-network.txt" | grep -E 'AF_INET6?' | grep -vE '127\.0\.0\.1' || true)"
rm -f "$EV/strace.raw"
if [ -z "$OUTBOUND" ] && [ -z "$BINDS" ]; then
  pass "strace: no outbound AF_INET/AF_INET6 connect, no non-loopback bind ($(wc -l < "$EV/strace-network.txt") network syscalls logged)"
else
  fail "strace saw outbound or wildcard sockets (strace-network.txt)"
  for p in $(printf '%s\n%s\n' "$OUTBOUND" "$BINDS" | awk 'NF{print $1}' | sort -u); do
    note "pid $p ran: $(grep "^$p execve" "$EV/strace-exec.txt" | tail -1 | cut -c1-160)"
  done
fi

echo "evidence: $EV"
[ "$FAIL" = 0 ] && echo "VERIFY PASS" || echo "VERIFY FAIL"
exit "$FAIL"
