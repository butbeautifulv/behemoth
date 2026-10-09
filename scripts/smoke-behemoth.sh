#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BASE="${BEHEMOTH_BASE:-http://127.0.0.1:3000}"
DB="${BEHEMOTH_DB:-$ROOT/data/smoke-behemoth.db}"
BIND="${BEHEMOTH_BIND:-127.0.0.1:3000}"

rm -f "$DB" "${DB}-wal" "${DB}-shm" 2>/dev/null || true
mkdir -p "$(dirname "$DB")"

cd "$ROOT"
cargo build -q

BEHEMOTH_DB="$DB" BEHEMOTH_BIND="$BIND" cargo run -q &
PID=$!
cleanup() {
  kill "$PID" 2>/dev/null || true
  wait "$PID" 2>/dev/null || true
}
cleanup_db() {
  rm -f "$DB" "${DB}-wal" "${DB}-shm" 2>/dev/null || true
}
trap 'cleanup; cleanup_db' EXIT

for i in $(seq 1 40); do
  if curl -sf "$BASE/health" >/dev/null; then
    break
  fi
  sleep 0.25
  if ! kill -0 "$PID" 2>/dev/null; then
    echo "server died before healthy" >&2
    exit 1
  fi
  if [[ "$i" -eq 40 ]]; then
    echo "timeout waiting for /health" >&2
    exit 1
  fi
done

echo "== health / ready =="
curl -sf "$BASE/health" | grep -q ok
curl -sf "$BASE/ready" | grep -q ready

echo "== CTI kill-chain =="
PHASE=$(curl -sf -X POST "$BASE/kill-chain/phases" \
  -H 'content-type: application/json' \
  -d '{"name":"Reconnaissance","order":1,"description":"recon"}')
PHASE_ID=$(echo "$PHASE" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')

echo "== CTI ATT&CK =="
curl -sf -X POST "$BASE/attack/tactics" \
  -H 'content-type: application/json' \
  -d '{"tactic_id":"TA0001","name":"Initial Access","short_name":"initial-access"}' >/dev/null
curl -sf -X POST "$BASE/attack/techniques" \
  -H 'content-type: application/json' \
  -d '{"technique_id":"T1190","name":"Exploit Public-Facing Application","tactic_ids":["TA0001"]}' >/dev/null

echo "== CTI diamond =="
curl -sf -X POST "$BASE/diamond/events" \
  -H 'content-type: application/json' \
  -d "{\"timestamp\":\"2026-01-01T00:00:00Z\",\"adversary\":\"a\",\"capability\":\"c\",\"infrastructure\":\"i\",\"victim\":\"v\",\"activity\":\"act\",\"attack_technique_ids\":[\"T1190\"],\"kill_chain_phase_ids\":[$PHASE_ID],\"confidence\":0.8}" >/dev/null

echo "== methodology empty =="
DOMAINS=$(curl -sf "$BASE/methodology/domains")
SKILLS=$(curl -sf "$BASE/methodology/skills")
[[ "$DOMAINS" == "[]" ]]
[[ "$SKILLS" == "[]" ]]

echo "== engagement + vector =="
ENG=$(curl -sf -X POST "$BASE/engagements" \
  -H 'content-type: application/json' \
  -d '{"name":"smoke-eng","type":"network_pentest","roe_json":{},"scope_json":{"cidrs":["10.0.0.0/8"]}}')
ENG_ID=$(echo "$ENG" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')

VEC=$(curl -sf -X POST "$BASE/engagements/$ENG_ID/vectors" \
  -H 'content-type: application/json' \
  -d '{"name":"primary","objective":"domain admin","plan":["pre_engagement","reconnaissance","exploitation","reporting"]}')
VEC_ID=$(echo "$VEC" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')

echo "== advance without evidence => 409 =="
CODE=$(curl -s -o /tmp/behemoth-adv.json -w '%{http_code}' -X POST "$BASE/vectors/$VEC_ID/advance" \
  -H 'content-type: application/json' -d '{}')
[[ "$CODE" == "409" ]]

echo "== approach fork =="
curl -sf -X POST "$BASE/vectors/$VEC_ID/actions" \
  -H 'content-type: application/json' \
  -d '{"summary":"nmap filtered","body_json":{}}' >/dev/null
FORK=$(curl -sf -X POST "$BASE/vectors/$VEC_ID/approaches" \
  -H 'content-type: application/json' \
  -d '{"name":"osint","reason":"ports filtered","mark_parent_dead_end":true}')
echo "$FORK" | python3 -c 'import sys,json; a=json.load(sys.stdin); assert a["name"]=="osint"'
ORI=$(curl -sf "$BASE/vectors/$VEC_ID/orientation")
echo "$ORI" | python3 -c 'import sys,json; o=json.load(sys.stdin); assert o["active_approach"]["name"]=="osint"; assert any(a["status"]=="dead_end" for a in o["approaches"])'

echo "== agent loop =="
for step in 1 2 3 4; do
  ORI=$(curl -sf "$BASE/vectors/$VEC_ID/orientation")
  echo "$ORI" | python3 -c 'import sys,json; o=json.load(sys.stdin); assert "current_phase" in o and "approaches" in o'
  curl -sf -X POST "$BASE/vectors/$VEC_ID/actions" \
    -H 'content-type: application/json' \
    -d "{\"summary\":\"step $step work\",\"body_json\":{\"n\":$step}}" >/dev/null
  if [[ "$step" -lt 4 ]]; then
    curl -sf -X POST "$BASE/vectors/$VEC_ID/advance" \
      -H 'content-type: application/json' -d '{}' >/dev/null
  else
    curl -sf -X POST "$BASE/vectors/$VEC_ID/findings" \
      -H 'content-type: application/json' \
      -d '{"title":"open port","summary":"found 445","severity":"medium"}' >/dev/null
    curl -sf -X POST "$BASE/vectors/$VEC_ID/advance" \
      -H 'content-type: application/json' -d '{}' >/dev/null
  fi
done

FINAL=$(curl -sf "$BASE/vectors/$VEC_ID")
echo "$FINAL" | python3 -c 'import sys,json; v=json.load(sys.stdin); assert v["status"]=="completed", v'

echo "== persist across restart =="
cleanup
trap - EXIT
BEHEMOTH_DB="$DB" BEHEMOTH_BIND="$BIND" cargo run -q &
PID=$!
trap cleanup EXIT
for i in $(seq 1 40); do
  curl -sf "$BASE/health" >/dev/null && break
  sleep 0.25
done
curl -sf "$BASE/engagements/$ENG_ID" | python3 -c 'import sys,json; assert json.load(sys.stdin)["name"]=="smoke-eng"'
curl -sf "$BASE/vectors/$VEC_ID" | python3 -c 'import sys,json; assert json.load(sys.stdin)["status"]=="completed"'

echo "OK smoke-behemoth"
