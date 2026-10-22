#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib/behemoth_curl.sh
source "$ROOT/scripts/lib/behemoth_curl.sh"
BASE="${BEHEMOTH_BASE:-http://127.0.0.1:3000}"
export BEHEMOTH_BASE="$BASE"
DB="${BEHEMOTH_DB:-$ROOT/data/smoke-behemoth.db}"
BIND="${BEHEMOTH_BIND:-127.0.0.1:3000}"

rm -f "$DB" "${DB}-wal" "${DB}-shm" 2>/dev/null || true
mkdir -p "$(dirname "$DB")"

cd "$ROOT"
cargo build -q

# Refuse to attach to a pre-existing listener on BIND (stale binary → false smoke).
HOSTPORT="${BIND}"
if curl -sf "http://${HOSTPORT}/health" >/dev/null 2>&1; then
  echo "refusing smoke: something already answers http://${HOSTPORT}/health — free the port first" >&2
  exit 1
fi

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
  if behemoth_curl -sf "$BASE/health" >/dev/null; then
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

echo "== health / ready / metrics / version / agents =="
behemoth_curl -sf "$BASE/health" | grep -q ok
behemoth_curl -sf "$BASE/ready" | grep -q ready
behemoth_curl -sf "$BASE/metrics" | grep -q 'behemoth_http_'
VER=$(behemoth_curl -sf "$BASE/version")
echo "$VER" | python3 -c 'import sys,json; v=json.load(sys.stdin); assert v.get("name")=="behemoth" and v.get("agents_sha256"), v'
behemoth_curl -sf "$BASE/agents.md" | grep -q 'Hard rules'
AGENTS=$(behemoth_curl -sf "$BASE/agents")
echo "$AGENTS" | python3 -c '
import sys,json
a=json.load(sys.stdin)
assert a.get("markdown") and "Hard rules" in a["markdown"], list(a.keys())
assert a.get("content_sha256")
'
SHA_A=$(echo "$AGENTS" | python3 -c 'import sys,json; print(json.load(sys.stdin)["content_sha256"])')
SHA_V=$(echo "$VER" | python3 -c 'import sys,json; print(json.load(sys.stdin)["agents_sha256"])')
[[ "$SHA_A" == "$SHA_V" ]]

echo "== CTI kill-chain =="
PHASE=$(behemoth_curl -sf -X POST "$BASE/kill-chain/phases" \
  -H 'content-type: application/json' \
  -d '{"name":"Reconnaissance","order":1,"description":"recon"}')
PHASE_ID=$(echo "$PHASE" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')

echo "== CTI ATT&CK =="
behemoth_curl -sf -X POST "$BASE/attack/tactics" \
  -H 'content-type: application/json' \
  -d '{"tactic_id":"TA0001","name":"Initial Access","short_name":"initial-access"}' >/dev/null
behemoth_curl -sf -X POST "$BASE/attack/techniques" \
  -H 'content-type: application/json' \
  -d '{"technique_id":"T1190","name":"Exploit Public-Facing Application","tactic_ids":["TA0001"]}' >/dev/null

echo "== CTI diamond =="
behemoth_curl -sf -X POST "$BASE/diamond/events" \
  -H 'content-type: application/json' \
  -d "{\"timestamp\":\"2026-01-01T00:00:00Z\",\"adversary\":\"a\",\"capability\":\"c\",\"infrastructure\":\"i\",\"victim\":\"v\",\"activity\":\"act\",\"attack_technique_ids\":[\"T1190\"],\"kill_chain_phase_ids\":[$PHASE_ID],\"confidence\":0.8}" >/dev/null

echo "== methodology empty =="
DOMAINS=$(behemoth_curl -sf "$BASE/methodology/domains")
SKILLS=$(behemoth_curl -sf "$BASE/methodology/skills")
[[ "$DOMAINS" == "[]" ]]
[[ "$SKILLS" == "[]" ]]

echo "== engagement RoE (legacy cidrs import) =="
ENG=$(behemoth_curl -sf -X POST "$BASE/engagements" \
  -H 'content-type: application/json' \
  -d '{"name":"smoke-eng","type":"network_pentest","roe_json":{},"scope_json":{"cidrs":["10.0.0.0/8"]}}')
ENG_ID=$(echo "$ENG" | python3 -c 'import sys,json; e=json.load(sys.stdin); assert e["roe_json"]["targets"]["in_scope"][0]["value"]=="10.0.0.0/8"; assert e["scope_json"]["in_scope"][0]["value"]=="10.0.0.0/8"; print(e["id"])')

echo "== invalid RoE => 400 =="
CODE=$(curl -s -o /tmp/behemoth-roe.json -w '%{http_code}' -X POST "$BASE/engagements" \
  -H 'content-type: application/json' \
  -d '{"name":"bad-roe","type":"network_pentest","roe_json":{"version":2}}')
[[ "$CODE" == "400" ]]

echo "== patch RoE fills gaps =="
behemoth_curl -sf -X PATCH "$BASE/engagements/$ENG_ID" \
  -H 'content-type: application/json' \
  -d '{"roe_json":{"version":1,"purpose":{"goal":"smoke pentest"},"targets":{"in_scope":[{"kind":"cidr","value":"10.0.0.0/8"}],"out_of_scope":[{"kind":"ip","value":"10.0.0.1"}]},"communications":{"emergency_contact":"soc@example.com","stop_conditions":["critical prod impact"]},"action_policy":{"reconnaissance":"allow_with_restrictions","network_scanning":"allow_with_restrictions","vulnerability_assessment":"requires_approval","exploitation":"requires_approval","privilege_escalation":"requires_approval","lateral_movement":"requires_approval","persistence":"prohibited","credential_testing":"requires_approval","social_engineering":"prohibited","denial_of_service":"prohibited","data_exfiltration":"prohibited","destructive_changes":"prohibited"}}}' >/dev/null

echo "== engagement + vector =="
VEC=$(behemoth_curl -sf -X POST "$BASE/engagements/$ENG_ID/vectors" \
  -H 'content-type: application/json' \
  -d '{"name":"primary","objective":"domain admin","plan":["pre_engagement","reconnaissance","exploitation","reporting"]}')
VEC_ID=$(echo "$VEC" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')

ORI=$(behemoth_curl -sf "$BASE/vectors/$VEC_ID/orientation")
echo "$ORI" | python3 -c 'import sys,json; o=json.load(sys.stdin); assert "roe" in o and "roe_gaps" in o; assert "no_in_scope_targets" not in o["roe_gaps"]; assert o["roe"]["targets"]["in_scope"][0]["value"]=="10.0.0.0/8"'

echo "== advance without evidence => 409 =="
CODE=$(curl -s -o /tmp/behemoth-adv.json -w '%{http_code}' -X POST "$BASE/vectors/$VEC_ID/advance" \
  -H 'content-type: application/json' -d '{}')
[[ "$CODE" == "409" ]]

echo "== approach fork =="
behemoth_curl -sf -X POST "$BASE/vectors/$VEC_ID/actions" \
  -H 'content-type: application/json' \
  -d '{"summary":"nmap filtered","body_json":{}}' >/dev/null
FORK=$(behemoth_curl -sf -X POST "$BASE/vectors/$VEC_ID/approaches" \
  -H 'content-type: application/json' \
  -d '{"name":"osint","reason":"ports filtered","mark_parent_dead_end":true}')
echo "$FORK" | python3 -c 'import sys,json; a=json.load(sys.stdin); assert a["name"]=="osint"'
ORI=$(behemoth_curl -sf "$BASE/vectors/$VEC_ID/orientation")
echo "$ORI" | python3 -c 'import sys,json; o=json.load(sys.stdin); assert o["active_approach"]["name"]=="osint"; assert any(a["status"]=="dead_end" for a in o["approaches"])'

echo "== agent loop =="
for step in 1 2 3 4; do
  ORI=$(behemoth_curl -sf "$BASE/vectors/$VEC_ID/orientation")
  echo "$ORI" | python3 -c 'import sys,json; o=json.load(sys.stdin); assert "current_phase" in o and "approaches" in o'
  behemoth_curl -sf -X POST "$BASE/vectors/$VEC_ID/actions" \
    -H 'content-type: application/json' \
    -d "{\"summary\":\"step $step work\",\"body_json\":{\"n\":$step}}" >/dev/null
  if [[ "$step" -lt 4 ]]; then
    behemoth_curl -sf -X POST "$BASE/vectors/$VEC_ID/advance" \
      -H 'content-type: application/json' -d '{}' >/dev/null
  else
    FIND=$(behemoth_curl -sf -X POST "$BASE/vectors/$VEC_ID/findings" \
      -H 'content-type: application/json' \
      -d '{"title":"open port","summary":"found 445","severity":"medium","technique_id":"T1190"}')
    FID=$(echo "$FIND" | python3 -c 'import sys,json; print(json.load(sys.stdin)["finding"]["id"])')
    ORI=$(behemoth_curl -sf "$BASE/vectors/$VEC_ID/orientation")
    echo "$ORI" | python3 -c "import sys,json; o=json.load(sys.stdin); assert $FID in o['findings_without_remediation'], o; assert 'findings_without_remediation' in o"
    behemoth_curl -sf -X PATCH "$BASE/findings/$FID/remediation" \
      -H 'content-type: application/json' \
      -d '{"remediation":"Filter SMB 445 at edge; alert on unexpected 445 from untrusted nets"}' >/dev/null
    FIND_WITH=$(behemoth_curl -sf -X POST "$BASE/vectors/$VEC_ID/findings" \
      -H 'content-type: application/json' \
      -d '{"title":"weak banner","summary":"legacy SMB","severity":"low","technique_id":"T1190","remediation":"Upgrade SMB stack; disable SMBv1"}')
    echo "$FIND_WITH" | python3 -c 'import sys,json; f=json.load(sys.stdin)["finding"]; assert f["remediation"]'
    HANDOFF=$(behemoth_curl -sf "$BASE/vectors/$VEC_ID/soc-handoff")
    echo "$HANDOFF" | python3 -c 'import sys,json; h=json.load(sys.stdin); assert len(h["findings"])>=2; assert all(f.get("remediation") for f in h["findings"]); assert any("TA0001" in f.get("tactic_ids",[]) for f in h["findings"]), h'
    ORI=$(behemoth_curl -sf "$BASE/vectors/$VEC_ID/orientation")
    echo "$ORI" | python3 -c 'import sys,json; o=json.load(sys.stdin); assert o["findings_without_remediation"]==[]'
    behemoth_curl -sf -X POST "$BASE/vectors/$VEC_ID/advance" \
      -H 'content-type: application/json' -d '{}' >/dev/null
  fi
done

FINAL=$(behemoth_curl -sf "$BASE/vectors/$VEC_ID")
echo "$FINAL" | python3 -c 'import sys,json; v=json.load(sys.stdin); assert v["status"]=="completed", v'

echo "== topology segment/host/nmap/graph =="
TOPO_ENG=$(behemoth_curl -sf -X POST "$BASE/engagements" \
  -H 'content-type: application/json' \
  -d '{"name":"topo-smoke","type":"network_pentest","roe_json":{"version":1,"purpose":{"goal":"topo"},"authorization":{"authorized_by":"t"},"targets":{"in_scope":[{"kind":"cidr","value":"10.0.0.0/8"}]}}}')
TOPO_EID=$(echo "$TOPO_ENG" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
SEG=$(behemoth_curl -sf -X POST "$BASE/engagements/$TOPO_EID/segments" \
  -H 'content-type: application/json' \
  -d '{"name":"dmz","cidrs":["10.0.0.0/24"],"source":"smoke"}')
SEG_ID=$(echo "$SEG" | python3 -c 'import sys,json; s=json.load(sys.stdin); assert s.get("cidrs")==["10.0.0.0/24"] or "10.0.0.0/24" in (s.get("cidrs") or []), s; print(s["id"])')
SEG2=$(behemoth_curl -sf -X POST "$BASE/engagements/$TOPO_EID/segments" \
  -H 'content-type: application/json' \
  -d '{"name":"internal","cidrs":["10.0.1.0/24"],"source":"smoke"}')
SEG2_ID=$(echo "$SEG2" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
behemoth_curl -sf -X POST "$BASE/engagements/$TOPO_EID/links" \
  -H 'content-type: application/json' \
  -d "{\"endpoint_a_type\":\"segment\",\"endpoint_a_id\":$SEG_ID,\"endpoint_b_type\":\"segment\",\"endpoint_b_id\":$SEG2_ID,\"kind\":\"route\",\"directed\":true,\"notes\":\"dmz→internal\"}" >/dev/null
HOST=$(behemoth_curl -sf -X POST "$BASE/engagements/$TOPO_EID/hosts" \
  -H 'content-type: application/json' \
  -d "{\"segment_id\":$SEG_ID,\"hostname\":\"web\",\"role\":\"server\",\"status\":\"observed\",\"addresses\":[{\"kind\":\"ipv4\",\"value\":\"10.0.0.5\"}]}")
HOST_ID=$(echo "$HOST" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
# name alias → hostname (gap R5)
HOST_ALIAS=$(behemoth_curl -sf -X POST "$BASE/engagements/$TOPO_EID/hosts" \
  -H 'content-type: application/json' \
  -d "{\"segment_id\":$SEG_ID,\"name\":\"alias-web\",\"role\":\"server\",\"addresses\":[{\"kind\":\"ipv4\",\"value\":\"10.0.0.6\"}]}")
echo "$HOST_ALIAS" | python3 -c 'import sys,json; h=json.load(sys.stdin); assert h.get("hostname")=="alias-web", h'
behemoth_curl -sf -X POST "$BASE/hosts/$HOST_ID/ports" \
  -H 'content-type: application/json' \
  -d '{"proto":"tcp","port":80,"state":"open","product":"nginx"}' >/dev/null
python3 - <<'PY' | behemoth_curl -sf -X POST "$BASE/engagements/$TOPO_EID/topology/ingest/nmap" \
  -H 'content-type: application/json' -d @- >/dev/null
import json
print(json.dumps({
  "xml": """<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.0.0.9" addrtype="ipv4"/><hostnames><hostname name="db" type="PTR"/></hostnames><ports><port protocol="tcp" portid="5432"><state state="open"/><service name="postgresql"/></port></ports></host></nmaprun>""",
  "source": "nmap"
}))
PY
echo "== bulk segments ingest =="
SEG_BULK=$(behemoth_curl -sf -X POST "$BASE/engagements/$TOPO_EID/topology/ingest/segments" \
  -H 'content-type: application/json' \
  -d '{"source":"smoke","segments":[{"name":"lab-a","cidrs":["10.9.0.0/24"]},{"name":"lab-b","cidrs":["10.9.1.0/24"]}]}')
echo "$SEG_BULK" | python3 -c 'import sys,json; b=json.load(sys.stdin); assert b.get("id") is not None, b'
echo "== bulk dns ingest =="
DNS=$(behemoth_curl -sf -X POST "$BASE/engagements/$TOPO_EID/topology/ingest/dns" \
  -H 'content-type: application/json' \
  -d '{"source":"smoke","records":[{"name":"a.lab","ip":"10.8.0.1"},{"name":"b.lab","ip":"10.8.0.2"},{"name":"c.lab","ip":"10.8.1.1"}]}')
echo "$DNS" | python3 -c 'import sys,json; b=json.load(sys.stdin); assert b["hosts_upserted"]>=3, b'
echo "== bulk endpoints ingest =="
EP=$(behemoth_curl -sf -X POST "$BASE/engagements/$TOPO_EID/topology/ingest/endpoints" \
  -H 'content-type: application/json' \
  -d '{"source":"smoke","segment_name":"dmz","endpoints":[{"host":"10.0.0.77","port":22},{"host":"10.0.0.77","port":443,"product":"https"}]}')
echo "$EP" | python3 -c 'import sys,json; b=json.load(sys.stdin); assert b["hosts_upserted"]>=1 and b["ports_upserted"]>=2, b'
echo "== mcp streamable http =="
MCP_INIT=$(behemoth_curl -sf -X POST "$BASE/mcp" \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}')
echo "$MCP_INIT" | python3 -c 'import sys,json; r=json.load(sys.stdin); assert r["result"]["protocolVersion"], r'
MCP_TOOLS=$(behemoth_curl -sf -X POST "$BASE/mcp" \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}')
echo "$MCP_TOOLS" | python3 -c 'import sys,json; r=json.load(sys.stdin); names=[t["name"] for t in r["result"]["tools"]]; assert "ingest_dns" in names and "report_md" in names and "set_focus" in names and "engagement_status" in names and "get_attack_graph" in names and "get_agents" in names, names'
echo "== report.md =="
behemoth_curl -sf "$BASE/engagements/$TOPO_EID/report.md" | grep -q 'Behemoth report'
GRAPH=$(behemoth_curl -sf "$BASE/engagements/$TOPO_EID/graph?format=json&collapse_ports=true")
echo "$GRAPH" | python3 -c 'import sys,json; g=json.load(sys.stdin); assert len(g["nodes"])>=2, g'
MER=$(behemoth_curl -sf "$BASE/engagements/$TOPO_EID/graph?format=mermaid")
echo "$MER" | python3 -c 'import sys,json; m=json.load(sys.stdin); assert "flowchart" in m["mermaid"]'
behemoth_curl -sf "$BASE/ui" | grep -q 'Engagements'
behemoth_curl -sf "$BASE/ui" | grep -q 'eng-grid'
behemoth_curl -sf "$BASE/ui" | grep -q 'eng-card'
behemoth_curl -sf "$BASE/ui" | grep -q '/ui/cti'
behemoth_curl -sf "$BASE/ui" | grep -q 'behemoth.theme'
behemoth_curl -sf "$BASE/ui" | grep -q 'theme-toggle'
behemoth_curl -sf "$BASE/ui/cti" | grep -q 'Kill-chain'
behemoth_curl -sf "$BASE/ui/cti" | grep -q 'ATT&CK'
behemoth_curl -sf "$BASE/ui/cti" | grep -q 'behemoth.theme'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'Behemoth'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'Engagements'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'renderOrientation'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q '/orientation'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'planTrailHtml'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'showOverviewAside'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'dagre_tb'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'klay_tb'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'elk.bundled.js'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'aside-w'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'engagementIdFromPath'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'field-grid'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'aside-resizer'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'data-theme'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'behemoth.theme'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'vector-ring'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'theme-toggle'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'header-tools'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'edge-opacity'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'behemoth.edgeOpacity'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'collapse-all'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'expand-hosts'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'expandedSegments'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'applyVisibleFilter'
behemoth_curl -sf "$BASE/ui/e/$TOPO_EID" | grep -q 'collapse_ports=false'
for asset in elk.bundled.js dagre.min.js klay.js; do
  behemoth_curl -sf -o "/tmp/behemoth-$asset" "$BASE/static/vendor/$asset"
  test "$(wc -c < "/tmp/behemoth-$asset")" -gt 10000
done
grep -q 'g.ELK\|function' /tmp/behemoth-elk.bundled.js
grep -q 'dagre' /tmp/behemoth-dagre.min.js
grep -q '\$klay\|klay' /tmp/behemoth-klay.js

echo "== inventory / issue ledger =="
TOPO_VEC=$(behemoth_curl -sf -X POST "$BASE/engagements/$TOPO_EID/vectors" \
  -H 'content-type: application/json' \
  -d '{"name":"issue-vec","objective":"inventory","plan":["reconnaissance","reporting"]}')
TOPO_VID=$(echo "$TOPO_VEC" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
behemoth_curl -sf -X POST "$BASE/vectors/$TOPO_VID/presences" \
  -H 'content-type: application/json' \
  -d "{\"host_id\":$HOST_ID,\"kind\":\"foothold\"}" >/dev/null
VG=$(behemoth_curl -sf "$BASE/engagements/$TOPO_EID/graph?format=json&collapse_ports=true&vector_id=$TOPO_VID")
echo "$VG" | python3 -c "import sys,json; g=json.load(sys.stdin); v=[n for n in g['nodes'] if n['id']=='vector:$TOPO_VID'][0]; assert v['label']=='issue-vec', v; assert (v.get('meta') or {}).get('plan')==['reconnaissance','reporting'], v"
COMP=$(behemoth_curl -sf -X POST "$BASE/hosts/$HOST_ID/components" \
  -H 'content-type: application/json' \
  -d '{"kind":"package","name":"nginx","version":"1.24","source":"smoke"}')
echo "$COMP" | python3 -c 'import sys,json; c=json.load(sys.stdin); assert c["name"]=="nginx"'
# idempotent upsert
COMP2=$(behemoth_curl -sf -X POST "$BASE/hosts/$HOST_ID/components" \
  -H 'content-type: application/json' \
  -d '{"kind":"package","name":"nginx","version":"1.25","source":"smoke"}')
echo "$COMP2" | python3 -c 'import sys,json,os; c=json.load(sys.stdin); assert c["version"]=="1.25"'
FIND=$(behemoth_curl -sf -X POST "$BASE/vectors/$TOPO_VID/findings" \
  -H 'content-type: application/json' \
  -d "{\"title\":\"weak tls\",\"summary\":\"tls1.0\",\"severity\":\"medium\",\"kind\":\"vuln\",\"cve_id\":\"CVE-2014-3566\",\"host_id\":$HOST_ID,\"component\":\"nginx\",\"remediation\":\"disable TLS 1.0\"}")
FID=$(echo "$FIND" | python3 -c 'import sys,json; print(json.load(sys.stdin)["finding"]["id"])')
# leave one open for graph badge / aggregate
FIND_OPEN=$(behemoth_curl -sf -X POST "$BASE/vectors/$TOPO_VID/findings" \
  -H 'content-type: application/json' \
  -d "{\"title\":\"banner leak\",\"summary\":\"server\",\"severity\":\"low\",\"kind\":\"misconfig\",\"host_id\":$HOST_ID}")
echo "$FIND_OPEN" | python3 -c 'import sys,json; assert json.load(sys.stdin)["finding"]["kind"]=="misconfig"'
behemoth_curl -sf -X PATCH "$BASE/findings/$FID/issue" \
  -H 'content-type: application/json' \
  -d '{"status":"remediated","fix_note":"tls1.2 only"}' | \
  python3 -c 'import sys,json; f=json.load(sys.stdin); assert f["status"]=="remediated", f; assert f.get("verified_at")'
ORI=$(behemoth_curl -sf "$BASE/vectors/$TOPO_VID/orientation")
echo "$ORI" | python3 -c 'import sys,json; o=json.load(sys.stdin); assert o.get("issues"), o; assert o["issues"]["recently_remediated"]>=1; assert o["issues"]["open_by_kind"].get("misconfig",0)>=1'
AGG=$(behemoth_curl -sf "$BASE/hosts/$HOST_ID")
echo "$AGG" | python3 -c 'import sys,json; a=json.load(sys.stdin); assert len(a["components"])>=1, a; assert len(a["open_findings"])>=1, a'
GRAPH2=$(behemoth_curl -sf "$BASE/engagements/$TOPO_EID/graph?format=json&collapse_ports=true")
echo "$GRAPH2" | python3 -c "import sys,json; g=json.load(sys.stdin); h=[n for n in g['nodes'] if n['id']=='host:$HOST_ID'][0]; assert (h.get('meta') or {}).get('open_issue_count',0)>=1, h"
HANDOFF_F=$(behemoth_curl -sf "$BASE/vectors/$TOPO_VID/soc-handoff?status=all&kind=vuln")
echo "$HANDOFF_F" | python3 -c 'import sys,json; h=json.load(sys.stdin); assert any(f.get("kind")=="vuln" for f in h["findings"]), h'

echo "== persist across restart =="
cleanup
trap - EXIT
BEHEMOTH_DB="$DB" BEHEMOTH_BIND="$BIND" cargo run -q &
PID=$!
trap cleanup EXIT
for i in $(seq 1 40); do
  behemoth_curl -sf "$BASE/health" >/dev/null && break
  sleep 0.25
done
behemoth_curl -sf "$BASE/engagements/$ENG_ID" | python3 -c 'import sys,json; assert json.load(sys.stdin)["name"]=="smoke-eng"'
behemoth_curl -sf "$BASE/vectors/$VEC_ID" | python3 -c 'import sys,json; assert json.load(sys.stdin)["status"]=="completed"'
behemoth_curl -sf "$BASE/engagements/$TOPO_EID/topology" | python3 -c 'import sys,json; t=json.load(sys.stdin); assert len(t["hosts"])>=2, t'


echo "== export engagement =="
EXPORT=$(behemoth_curl -sf "$BASE/engagements/$ENG_ID/export")
echo "$EXPORT" | python3 -c 'import sys,json; e=json.load(sys.stdin); assert "engagement" in e and "vectors" in e and "topology" in e and "findings" in e and "focus_vector_id" in e, list(e.keys())'

echo "== focus depth-first + attack-graph =="
FOCUS_ENG=$(behemoth_curl -sf -X POST "$BASE/engagements" \
  -H 'content-type: application/json' \
  -d '{"name":"focus-smoke","type":"network_pentest","roe_json":{},"scope_json":{}}')
FOCUS_EID=$(echo "$FOCUS_ENG" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
FV1=$(behemoth_curl -sf -X POST "$BASE/engagements/$FOCUS_EID/vectors" \
  -H 'content-type: application/json' \
  -d '{"name":"deep","objective":"finish first","plan":["reconnaissance","enumeration"]}')
FV1_ID=$(echo "$FV1" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
CODE=$(curl -s -o /tmp/behemoth-focus-busy.json -w '%{http_code}' -X POST "$BASE/engagements/$FOCUS_EID/vectors" \
  -H 'content-type: application/json' \
  -d '{"name":"hop","objective":"breadth","plan":["reconnaissance"]}')
[[ "$CODE" == "409" ]]
FV2=$(behemoth_curl -sf -X POST "$BASE/engagements/$FOCUS_EID/vectors" \
  -H 'content-type: application/json' \
  -d '{"name":"hop","objective":"breadth","plan":["reconnaissance"],"supersede_focus":true,"supersede_reason":"smoke supersede to verify shelve+focus switch"}')
FV2_ID=$(echo "$FV2" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
CODE=$(curl -s -o /tmp/behemoth-shelved-act.json -w '%{http_code}' -X POST "$BASE/vectors/$FV1_ID/actions" \
  -H 'content-type: application/json' \
  -d '{"summary":"on shelved","body_json":{}}')
[[ "$CODE" == "409" ]]
EORI=$(behemoth_curl -sf "$BASE/engagements/$FOCUS_EID/orientation")
echo "$EORI" | python3 -c "import sys,json; o=json.load(sys.stdin); assert o['focus_vector_id']==$FV2_ID, o; assert any(v['id']==$FV2_ID and v['is_focus'] for v in o['vectors'])"
AG=$(behemoth_curl -sf "$BASE/vectors/$FV2_ID/attack-graph")
echo "$AG" | python3 -c 'import sys,json; g=json.load(sys.stdin); kinds={n["kind"] for n in g["nodes"]}; assert "vector" in kinds and "phase" in kinds, kinds'
behemoth_curl -sf "$BASE/ui/e/$FOCUS_EID?mode=attack&vec=$FV2_ID" | grep -q 'mode-attack'
behemoth_curl -sf "$BASE/ui/e/$FOCUS_EID" | grep -q 'attack-graph'
behemoth_curl -sf "$BASE/ui/e/$FOCUS_EID" | grep -q 'canvas-mode'

echo "== auth keyed mode =="
cleanup
trap - EXIT
AUTH_DB="$ROOT/data/smoke-behemoth-auth.db"
rm -f "$AUTH_DB" "${AUTH_DB}-wal" "${AUTH_DB}-shm" 2>/dev/null || true
export BEHEMOTH_API_KEY="smoke-secret"
BEHEMOTH_DB="$AUTH_DB" BEHEMOTH_BIND="$BIND" BEHEMOTH_API_KEY="$BEHEMOTH_API_KEY" cargo run -q &
PID=$!
trap 'cleanup; rm -f "$AUTH_DB" "${AUTH_DB}-wal" "${AUTH_DB}-shm" 2>/dev/null || true' EXIT
for i in $(seq 1 40); do
  behemoth_curl -sf "$BASE/health" >/dev/null && break
  sleep 0.25
done
CODE=$(curl -s -o /tmp/behemoth-auth.json -w '%{http_code}' -X POST "$BASE/engagements"   -H 'content-type: application/json'   -d '{"name":"auth-deny","type":"network_pentest","roe_json":{},"scope_json":{}}')
[[ "$CODE" == "401" ]]
behemoth_curl -sf -X POST "$BASE/engagements"   -H 'content-type: application/json'   -d '{"name":"auth-ok","type":"network_pentest","roe_json":{},"scope_json":{}}' |   python3 -c 'import sys,json; assert json.load(sys.stdin)["name"]=="auth-ok"'
behemoth_curl -sf "$BASE/ui" | grep -qi html

echo "OK smoke-behemoth"
