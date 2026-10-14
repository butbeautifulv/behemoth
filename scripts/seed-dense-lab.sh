#!/usr/bin/env bash
# Idempotent dense-lab engagement seed (segments/hosts with segment_name, links, vector, samples).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib/behemoth_curl.sh
source "$ROOT/scripts/lib/behemoth_curl.sh"

BASE="${BEHEMOTH_BASE:-http://127.0.0.1:3000}"
export BEHEMOTH_BASE="$BASE"

echo "== wait for $BASE/health =="
for i in $(seq 1 40); do
  if behemoth_curl -sf "$BASE/health" >/dev/null; then
    break
  fi
  sleep 0.25
  if [[ "$i" -eq 40 ]]; then
    echo "timeout waiting for /health" >&2
    exit 1
  fi
done

echo "== find-or-create engagement dense-lab =="
LIST=$(behemoth_curl -sf "$BASE/engagements" || echo '[]')
ENG_ID=$(echo "$LIST" | python3 -c '
import sys, json
rows = json.load(sys.stdin)
for e in rows:
    if e.get("name") == "dense-lab":
        print(e["id"])
        break
')
if [[ -z "$ENG_ID" ]]; then
  ENG=$(behemoth_curl -sf -X POST "$BASE/engagements" \
    -H 'content-type: application/json' \
    -d '{"name":"dense-lab","type":"network_pentest","roe_json":{"purpose":{"goal":"dense lab seed"},"targets":{"in_scope":[{"kind":"cidr","value":"10.10.0.0/16"}],"out_of_scope":[{"kind":"cidr","value":"10.255.0.0/16"}]},"communications":{"emergency_contact":"lab@example","stop_conditions":["stop"]}},"scope_json":{}}')
  ENG_ID=$(echo "$ENG" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
fi
echo "engagement_id=$ENG_ID"

echo "== upsert segments + hosts (segment_name) =="
behemoth_curl -sf -X POST "$BASE/engagements/$ENG_ID/topology/upsert" \
  -H 'content-type: application/json' \
  -d '{
    "source": "seed-dense-lab",
    "segments": [
      {"name":"dmz","cidrs":["10.10.0.0/24"]},
      {"name":"corp","cidrs":["10.10.1.0/24"]},
      {"name":"ot","cidrs":["10.10.2.0/24"]}
    ],
    "hosts": [
      {"external_key":"dense-edge-fw","hostname":"edge-fw","role":"firewall","segment_name":"dmz","addresses":[{"kind":"ipv4","value":"10.10.0.1"}],"ports":[{"proto":"tcp","port":443,"state":"open","product":"https"}]},
      {"external_key":"dense-web-01","hostname":"web-01","role":"server","segment_name":"dmz","addresses":[{"kind":"ipv4","value":"10.10.0.10"}],"ports":[{"proto":"tcp","port":80,"state":"open","product":"http"},{"proto":"tcp","port":443,"state":"open","product":"https"}]},
      {"external_key":"dense-jump-01","hostname":"jump-01","role":"server","segment_name":"corp","addresses":[{"kind":"ipv4","value":"10.10.1.5"}],"ports":[{"proto":"tcp","port":22,"state":"open","product":"ssh"}]},
      {"external_key":"dense-dc-01","hostname":"dc-01","role":"dc","segment_name":"corp","addresses":[{"kind":"ipv4","value":"10.10.1.10"}],"ports":[{"proto":"tcp","port":445,"state":"open","product":"smb"}]},
      {"external_key":"dense-hmi-01","hostname":"hmi-01","role":"workstation","segment_name":"ot","addresses":[{"kind":"ipv4","value":"10.10.2.20"}],"ports":[{"proto":"tcp","port":502,"state":"open","product":"modbus"}]}
    ]
  }' >/dev/null

HOSTS=$(behemoth_curl -sf "$BASE/engagements/$ENG_ID/hosts")
python3 -c '
import sys, json
hosts = json.load(sys.stdin)
assert hosts, "no hosts"
missing = [h.get("hostname") for h in hosts if not h.get("segment_id")]
assert not missing, "hosts missing segment_id: %s" % missing
print("hosts=%d all have segment_id" % len(hosts))
' <<<"$HOSTS"

# Resolve host ids for links
read -r EDGE WEB JUMP DC HMI < <(echo "$HOSTS" | python3 -c '
import sys, json
by = {h.get("hostname"): h["id"] for h in json.load(sys.stdin)}
print(by["edge-fw"], by["web-01"], by["jump-01"], by["dc-01"], by["hmi-01"])
')

echo "== links (idempotent best-effort) =="
for pair in "$EDGE:$WEB:dmz-front" "$WEB:$JUMP:jump" "$JUMP:$DC:ad" "$JUMP:$HMI:ot-bridge"; do
  IFS=: read -r A B LABEL <<<"$pair"
  CODE=$(behemoth_curl -s -o /tmp/behemoth-link.json -w '%{http_code}' -X POST "$BASE/engagements/$ENG_ID/links" \
    -H 'content-type: application/json' \
    -d "{\"endpoint_a_type\":\"host\",\"endpoint_a_id\":$A,\"endpoint_b_type\":\"host\",\"endpoint_b_id\":$B,\"kind\":\"route\",\"directed\":true,\"notes\":\"$LABEL\",\"source\":\"seed-dense-lab\"}" || true)
  # 201 created or 409 conflict both fine for idempotent seed
  if [[ "$CODE" != "201" && "$CODE" != "409" && "$CODE" != "200" ]]; then
    echo "link $LABEL HTTP $CODE $(cat /tmp/behemoth-link.json 2>/dev/null || true)" >&2
  fi
done

echo "== find-or-create vector recon-wave =="
VECS=$(behemoth_curl -sf "$BASE/engagements/$ENG_ID/vectors")
VEC_ID=$(echo "$VECS" | python3 -c '
import sys, json
rows = json.load(sys.stdin)
for v in rows:
    if v.get("name") == "recon-wave":
        print(v["id"])
        break
')
if [[ -z "$VEC_ID" ]]; then
  CODE=$(behemoth_curl -s -o /tmp/behemoth-dense-vec.json -w '%{http_code}' -X POST "$BASE/engagements/$ENG_ID/vectors" \
    -H 'content-type: application/json' \
    -d '{"name":"recon-wave","objective":"map dense lab","plan":["pre_engagement","reconnaissance","enumeration","vulnerability_analysis","exploitation","reporting"]}')
  if [[ "$CODE" == "409" ]]; then
    VEC=$(behemoth_curl -sf -X POST "$BASE/engagements/$ENG_ID/vectors" \
      -H 'content-type: application/json' \
      -d '{"name":"recon-wave","objective":"map dense lab","plan":["pre_engagement","reconnaissance","enumeration","vulnerability_analysis","exploitation","reporting"],"supersede_focus":true,"supersede_reason":"dense-lab seed needs recon-wave as engagement focus"}')
  else
    [[ "$CODE" == "200" || "$CODE" == "201" ]] || { echo "create vector HTTP $CODE $(cat /tmp/behemoth-dense-vec.json)" >&2; exit 1; }
    VEC=$(cat /tmp/behemoth-dense-vec.json)
  fi
  VEC_ID=$(echo "$VEC" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
else
  behemoth_curl -sf -X POST "$BASE/engagements/$ENG_ID/focus" \
    -H 'content-type: application/json' \
    -d "{\"vector_id\":$VEC_ID,\"reason\":\"dense-lab seed focuses existing recon-wave vector\"}" >/dev/null || true
fi
echo "vector_id=$VEC_ID"

echo "== sample action / finding / presence =="
behemoth_curl -sf -X POST "$BASE/vectors/$VEC_ID/actions" \
  -H 'content-type: application/json' \
  -d '{"summary":"seed: nmap sweep","body_json":{"seed":true},"idempotency_key":"dense-lab-action-1"}' >/dev/null

behemoth_curl -sf -X POST "$BASE/vectors/$VEC_ID/findings" \
  -H 'content-type: application/json' \
  -d "{\"title\":\"Open HTTP\",\"summary\":\"web-01 :80\",\"severity\":\"low\",\"kind\":\"vuln\",\"status\":\"open\",\"host_id\":$WEB,\"idempotency_key\":\"dense-lab-finding-1\"}" >/dev/null

behemoth_curl -sf -X POST "$BASE/vectors/$VEC_ID/presences" \
  -H 'content-type: application/json' \
  -d "{\"host_id\":$WEB,\"kind\":\"foothold\",\"notes\":\"seed\"}" >/dev/null || true

echo "== assert contains edges =="
GRAPH=$(behemoth_curl -sf "$BASE/engagements/$ENG_ID/graph?vector_id=$VEC_ID")
python3 -c '
import sys, json
g = json.load(sys.stdin)
edges = g.get("edges") or []
contains = [e for e in edges if e.get("kind") == "contains"]
assert len(contains) > 0, f"expected contains edges, got keys={list(g.keys())} edges={len(edges)}"
print(f"contains_edges={len(contains)} total_edges={len(edges)}")
' <<<"$GRAPH"

echo "UI: $BASE/ui/e/$ENG_ID?vec=$VEC_ID"
echo "dense-lab seed OK"
