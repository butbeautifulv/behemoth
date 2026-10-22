#!/usr/bin/env bash
# Concurrent HTTP load against a running Behemoth (or starts ephemeral).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib/behemoth_curl.sh
source "$ROOT/scripts/lib/behemoth_curl.sh"
BASE="${BEHEMOTH_BASE:-http://127.0.0.1:3010}"
export BEHEMOTH_BASE="$BASE"
BIND="${BEHEMOTH_BIND:-127.0.0.1:3010}"
DB="${BEHEMOTH_DB:-$ROOT/data/load-behemoth.db}"
LOAD_N="${LOAD_N:-32}"
OWNED_SERVER=0
PID=""

cleanup() {
  if [[ "$OWNED_SERVER" -eq 1 && -n "${PID:-}" ]]; then
    kill "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

if ! behemoth_curl -sf "$BASE/health" >/dev/null 2>&1; then
  rm -f "$DB" "${DB}-wal" "${DB}-shm" 2>/dev/null || true
  mkdir -p "$(dirname "$DB")"
  cd "$ROOT"
  cargo build -q
  BEHEMOTH_DB="$DB" BEHEMOTH_BIND="$BIND" cargo run -q &
  PID=$!
  OWNED_SERVER=1
  for i in $(seq 1 60); do
    behemoth_curl -sf "$BASE/health" >/dev/null && break
    sleep 0.25
    if ! kill -0 "$PID" 2>/dev/null; then
      echo "server died" >&2
      exit 1
    fi
    if [[ "$i" -eq 60 ]]; then
      echo "timeout waiting for health" >&2
      exit 1
    fi
  done
fi

echo "== load setup N=$LOAD_N base=$BASE =="
export BEHEMOTH_BASE="$BASE"
export LOAD_N
python3 <<'PY'
import json, os, sys, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

base = os.environ["BEHEMOTH_BASE"].rstrip("/")
n = int(os.environ.get("LOAD_N", "32"))

def req(method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    r = urllib.request.Request(
        base + path,
        data=data,
        method=method,
        headers={"content-type": "application/json"} if body is not None else {},
    )
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            payload = json.loads(raw) if raw else None
        except Exception:
            payload = raw.decode("utf-8", "replace")
        return e.code, payload

def must(code, path, *ok):
    if code not in ok:
        raise SystemExit(f"FAIL {path} → {code}")

st, eng = req("POST", "/engagements", {
    "name": "load-eng",
    "type": "network_pentest",
    "roe_json": {},
    "scope_json": {"cidrs": ["10.0.0.0/8"]},
})
must(st, "create eng", 200, 201)
eng_id = eng["id"]
st, vec = req("POST", f"/engagements/{eng_id}/vectors", {
    "name": "load-v",
    "objective": "load",
    "plan": ["reconnaissance", "exploitation", "reporting"],
})
must(st, "create vec", 200, 201)
vid = vec["id"]

print("== burst identical idempotency_key ==")
def post_same(_):
    return req("POST", f"/vectors/{vid}/actions", {
        "summary": "burst",
        "body_json": {},
        "idempotency_key": "load-same",
    })

with ThreadPoolExecutor(max_workers=n) as ex:
    codes = [f.result()[0] for f in as_completed([ex.submit(post_same, i) for i in range(n)])]
if any(c >= 500 for c in codes):
    raise SystemExit(f"5xx in idempotency burst: {codes}")
if not all(c in (200, 201) for c in codes):
    raise SystemExit(f"unexpected codes: {set(codes)}")
st, ledger = req("GET", f"/vectors/{vid}/ledger?limit=200")
must(st, "ledger", 200)
actions = [e for e in ledger if e["kind"] == "action" and e.get("idempotency_key") == "load-same"]
if len(actions) != 1:
    raise SystemExit(f"idempotency failed: {len(actions)} rows")
print("  idempotency OK (1 row)")

print("== orientation burst ==")
with ThreadPoolExecutor(max_workers=n) as ex:
    oris = [f.result()[0] for f in as_completed([ex.submit(lambda: req("GET", f"/vectors/{vid}/orientation")) for _ in range(n)])]
if any(c != 200 for c in oris):
    raise SystemExit(f"orientation failed: {set(oris)}")
print("  orientation OK")

print("== concurrent advance ==")
st, _ = req("POST", f"/vectors/{vid}/actions", {
    "summary": "pre-advance",
    "body_json": {},
    "idempotency_key": "pre-adv",
})
must(st, "pre-adv", 200, 201)
st, _ = req("POST", f"/vectors/{vid}/advance", {})
must(st, "sequential advance", 200)
st, v = req("GET", f"/vectors/{vid}")
must(st, "get vec", 200)
if v["current_phase_index"] != 1:
    raise SystemExit(f"index {v['current_phase_index']} want 1")

st, _ = req("POST", f"/vectors/{vid}/actions", {
    "summary": "phase2",
    "body_json": {},
    "idempotency_key": "pre-adv-2",
})
must(st, "phase2 evidence", 200, 201)

def adv(_):
    return req("POST", f"/vectors/{vid}/advance", {})

with ThreadPoolExecutor(max_workers=16) as ex:
    adv_codes = [f.result()[0] for f in as_completed([ex.submit(adv, i) for i in range(16)])]
if any(c >= 500 for c in adv_codes):
    raise SystemExit(f"5xx on advance: {adv_codes}")
oks = sum(1 for c in adv_codes if c == 200)
if oks != 1:
    raise SystemExit(f"expected 1 successful concurrent advance, got {oks} codes={adv_codes}")
st, v = req("GET", f"/vectors/{vid}")
must(st, "get vec2", 200)
if v["current_phase_index"] != 2:
    raise SystemExit(f"index {v['current_phase_index']} want 2")
print(f"  advance OK (index=2, concurrent_successes={oks})")
print("OK load-behemoth")
PY
