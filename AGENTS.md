# Behemoth — agent playbook

**Canonical copy is live on the instance you call** — `GET {BEHEMOTH_BASE}/agents` (JSON) or `GET {BEHEMOTH_BASE}/agents.md`, or MCP `get_agents`. Revalidate with `GET /version` → `agents_sha256`. Do **not** trust a host-disk `AGENTS.md` mirror.

Behemoth is an **orientation ledger** for a pentest AI: you record where you are, what you tried, and what you found. It does **not** run exploits or tools — only HTTP state.

Default base URL: `http://127.0.0.1:3000` (`BEHEMOTH_BIND`).  
Dev/run/docker: [README.md](README.md). Links below are **repo-relative** (not HTTP paths).

## Auth

- Optional `BEHEMOTH_API_KEY`: when set, **writes** need `Authorization: Bearer <key>`.
- `BEHEMOTH_REQUIRE_AUTH_READ=true` also gates GET APIs (except `/health`, `/ready`, `/metrics`, `/version`, `/agents`, `/agents.md`, `/ui*`, `/static/*`).
- Prefer MCP over raw curl when available — it sends the Bearer for you.
- **Remote (P30):** Streamable HTTP `POST {BEHEMOTH_BASE}/mcp` (stateless JSON-RPC). See [docs/ops/MCP.md](docs/ops/MCP.md).
- **Local fallback:** stdio binary `behemoth-mcp` (`BEHEMOTH_BASE` + `BEHEMOTH_API_KEY`).
- See `.env.example`.

## Hard rules

1. Call `GET /engagements/{id}/orientation` (or MCP `engagement_status`) **before picking/creating a vector**, then `GET /vectors/{id}/orientation` **before every step** (read `roe`, `roe_gaps`, `blockers`, `focus`, `topology`).
2. One **current phase** and one **active approach** at a time.
3. Every `action` / `finding` binds to `(engagement, vector, current phase, active approach)`.
4. `POST .../advance` without evidence on the active approach → **409**. Use `skip_reason` only when you must skip with an explicit reason (prefer finishing the phase — do not use skip to hop engagements).
5. No phase jump or retreat. Advance only to the next plan entry.
6. If a try fails, **fork** an approach (parent becomes `dead_end` by default). History stays in orientation.
7. Never invent phases outside the canonical list. Never skip the loop.
8. After recon, upsert **topology** (hosts/ports/links) and bind findings to assets; mark footholds via presences. Topology writes are engagement-scoped and **not** blocked by focus.
9. When `BEHEMOTH_ROE_HARD_GATES=true` (prod helm default), expired / out-of-window RoE makes `advance` **409** — soft `roe_gaps` in orientation still apply either way.
10. Archive via `GET /engagements/{id}/export` (JSON bundle) when handing off without UI.
11. **Hard engagement focus (depth-first across vectors):** only `focus_vector_id` accepts writes (`actions` / `findings` / `advance` / `fork` / `presences` / approach activate|dead_end). Creating a second vector while focus is `active` → **409** `focus_vector_busy` unless `supersede_focus` + `supersede_reason` (≥20 chars), which shelves the previous focus. Use `POST /engagements/{id}/focus` (or MCP `set_focus`) to unshelve. Attack path canvas: `/ui/e/{id}?mode=attack&vec={focus}` — see [docs/attack-path.md](docs/attack-path.md).

## Mandatory loop

```text
0. GET /agents (or MCP get_agents) — or revalidate via /version.agents_sha256
1. POST /engagements
2. GET  /engagements/{id}/orientation   # focus_vector_id + vectors[] + blockers
3. POST /engagements/{id}/vectors       # becomes focus; if busy → supersede_focus+reason
4. loop until focus vector status=completed:
     GET  /vectors/{id}/orientation     # must show is_focus=true
     # do real work offline (tools live elsewhere)
     POST /vectors/{id}/actions
     POST /vectors/{id}/findings        # optional
     POST /vectors/{id}/approaches      # fork same phase if needed
     POST /vectors/{id}/advance
5. only then create/supersede another vector (or set_focus)
6. close engagement when done
```

**Fork vs advance**

| Situation | Call |
|-----------|------|
| Same phase, different method (e.g. nmap failed → OSINT) | `POST .../approaches` |
| Current try succeeded enough to move on | `POST .../advance` |
| Must leave phase with no useful work | `POST .../advance` with `{"skip_reason":"..."}` |

## Health

```bash
curl -sf "$BASE/health"   # -> ok
curl -sf "$BASE/ready"    # -> ready (DB ping)
```

## Canonical phases

Use only these slugs in `plan[]` (order can be a subset / reorder):

`pre_engagement` → `threat_modeling` → `reconnaissance` → `enumeration` → `vulnerability_analysis` → `exploitation` → `post_exploitation` → `objectives` → `reporting`

## Engagement types

`full_scope` | `assumed_breach` | `objective_based` | `purple_team` | `network_pentest` | `web_pentest` | `api_pentest` | `mobile_pentest` | `wireless_pentest` | `social_engineering`

## API cheat sheet

Set `BASE=http://127.0.0.1:3000`.

### Create engagement

`POST /engagements`

Prefer a structured **RoeV1** in `roe_json` (NIST-trimmed). Empty `{}` applies safe defaults and leaves `roe_gaps` for you to clear. Legacy `scope_json: {"cidrs":[...]}` is imported into `roe.targets.in_scope` when targets are empty; thereafter `scope_json` is a mirror of targets.

```json
{
  "name": "acme-q1",
  "type": "network_pentest",
  "roe_json": {
    "version": 1,
    "purpose": { "goal": "assess external perimeter", "expected_outcome": "findings + SOC remediations" },
    "authorization": { "authorized_by": "CISO", "organization": "Acme", "valid_until": "2026-12-31T23:59:59Z" },
    "targets": {
      "in_scope": [{ "kind": "cidr", "value": "10.0.0.0/8" }],
      "out_of_scope": [{ "kind": "ip", "value": "10.0.0.1", "notes": "DC — no active scans" }]
    },
    "schedule": {
      "timezone": "Europe/Moscow",
      "windows": [{ "start": "2026-06-01T00:00:00Z", "end": "2026-06-30T23:59:59Z" }],
      "source_ips": ["203.0.113.10"]
    },
    "action_policy": {
      "reconnaissance": "allow_with_restrictions",
      "network_scanning": "allow_with_restrictions",
      "vulnerability_assessment": "requires_approval",
      "exploitation": "requires_approval",
      "privilege_escalation": "requires_approval",
      "lateral_movement": "requires_approval",
      "persistence": "prohibited",
      "credential_testing": "requires_approval",
      "social_engineering": "prohibited",
      "denial_of_service": "prohibited",
      "data_exfiltration": "prohibited",
      "destructive_changes": "prohibited"
    },
    "communications": {
      "emergency_contact": "soc@acme.example",
      "stop_conditions": ["critical prod impact", "real adversary detected"]
    },
    "data_handling": { "collect_min_evidence": true, "secrets": "redact" },
    "restrictions": ["no DoS", "no phishing"]
  }
}
```

`PATCH /engagements/{id}` with `roe_json` **fully replaces** RoE (no deep merge). Send a **complete** RoeV1 — a partial body resets omitted fields to defaults (e.g. wiping `targets`). Omit `roe_json` to leave RoE unchanged.

Defaults when `roe_json` is `{}`: DoS / destructive / exfil → `prohibited`; recon/scan → `allow_with_restrictions`; other actions → `requires_approval`.

### Create vector

`POST /engagements/{engagement_id}/vectors`

```json
{
  "name": "primary",
  "objective": "domain admin",
  "plan": ["pre_engagement", "reconnaissance", "exploitation", "reporting"]
}
```

Response includes `id`, `active_approach_id`, `current_phase_index`.

### Orientation (always)

`GET /vectors/{vector_id}/orientation`

Read these fields:

| Field | Use |
|-------|-----|
| `current_phase` | Where you must work now |
| `next_phase` | What advance will open |
| `blockers[]` | Why advance would fail (fix them) |
| `active_approach` | Current try branch |
| `approaches[]` | All tries including `dead_end` — do not forget failed methods |
| `recent_entries` | Last ledger rows |
| `open_findings` | Findings so far (includes `remediation` when set) |
| `findings_without_remediation[]` | Finding ids still missing a SOC-facing fix — PATCH or include on next finding |
| `roe` | Parsed RoeV1 — targets, action_policy, schedule, contacts |
| `roe_gaps[]` | Soft gaps (`no_in_scope_targets`, `missing_purpose_goal`, `missing_emergency_contact`, `missing_stop_conditions`, `no_out_of_scope_declared`, `authorization_expired`, …) |
| `blockers[]` | May include `outside_roe_testing_window` (informational; advance still allowed) |

Honor `roe.action_policy` and out-of-scope **yourself** — Behemoth will not 409 offline work that violates RoE.

Orientation also includes `topology` (counts, footholds/targets, unbound findings, soft `scope_warnings`) and `issues` (open-by-kind, open remediation debt, unbound, recently remediated). Docs: [docs/topology.md](docs/topology.md) · [docs/inventory.md](docs/inventory.md).

### Topology (alongside vectors)

After offline recon, upsert engagement topology (Behemoth does not scan):

```text
POST /engagements/{id}/segments
POST /engagements/{id}/hosts          # + addresses
POST /hosts/{id}/ports
POST /hosts/{id}/components           # os|package|service|cert|other upsert
GET  /hosts/{id}                      # aggregate: host+addrs+ports+components+open_findings
POST /engagements/{id}/links          # segment↔segment or host↔host
POST /engagements/{id}/topology/upsert
POST /engagements/{id}/topology/ingest/nmap   # {"xml":"..."}
POST /engagements/{id}/topology/ingest/endpoints  # flat JSON host+port list (see below)
POST /engagements/{id}/topology/ingest/segments   # bulk segments with cidrs
POST /engagements/{id}/topology/ingest/dns        # AXFR/DNS records → segments+/24 hosts
GET  /engagements/{id}/report.md                  # markdown handoff report
POST /mcp                                         # Streamable HTTP MCP (JSON-RPC)
PATCH /findings/{id}/asset            # {"host_id":1,"port_id":2}
POST /vectors/{id}/presences          # foothold|target|pivot
GET  /engagements/{id}/topology
GET  /engagements/{id}/graph?format=json|mermaid&vector_id=&collapse_ports=true
GET  /ui                              # engagement list (home)
GET  /ui/e/{id}                       # workspace: click segment→hosts→ports; edge opacity slider; aside overview/orientation
GET  /ui/e/{id}?severity=&kind=&segment=  # client filter findings (+ segment graph focus)
GET  /ui/cti                          # CTI catalog (kill-chain, ATT&CK, diamond, methodology)
```

**Segment** — send `cidrs` when known (CIDR list; required-when-known for map readability):

```json
{"name":"dmz","cidrs":["10.0.0.0/24"],"vlan":"10","source":"manual"}
```

**Host** — field is `hostname` (persisted). Agents that send `name` are accepted as an alias for `hostname`:

```json
{"hostname":"web","role":"server","status":"observed","segment_id":1,"addresses":[{"kind":"ipv4","value":"10.0.0.5"}]}
```

```json
{"name":"web","role":"server","addresses":[{"kind":"ipv4","value":"10.0.0.5"}]}
```

**Links** — `endpoint_*_type` is `segment` or `host`:

```json
{"endpoint_a_type":"host","endpoint_a_id":1,"endpoint_b_type":"host","endpoint_b_id":2,"kind":"l3","directed":false}
```

```json
{"endpoint_a_type":"segment","endpoint_a_id":1,"endpoint_b_type":"segment","endpoint_b_id":2,"kind":"route","directed":true,"notes":"dmz→internal"}
```

Host roles: `unknown|server|workstation|gateway|firewall|dc|other`. Status: `unknown|observed|compromised|denied`. Soft RoE `scope_hint` on listed hosts — not a write gate.

### Bulk endpoints (JSON)

`POST /engagements/{id}/topology/ingest/endpoints` — flat list of network endpoints; groups by host and upserts Host/Address/Port (max 10000 rows).

```json
{
  "source": "masscan",
  "segment_name": "dmz",
  "default_proto": "tcp",
  "endpoints": [
    {"host": "10.0.0.12", "port": 445, "proto": "tcp", "state": "open", "product": "smb"},
    {"host": "10.0.0.12", "port": 3389},
    {"host": "web.acme.local", "port": 443, "hostname": "web.acme.local"}
  ]
}
```

`host` = ipv4 / ipv6 / hostname. Optional per row: `state`, `product`, `version`, `banner`, `hostname`, `role`, `segment_name`/`segment_id`, `external_key` (default `ep:{host}`).

### Bulk segments

`POST /engagements/{id}/topology/ingest/segments` — upsert many segments (max 2000):

```json
{
  "source": "recon",
  "segments": [
    {"name": "dmz", "cidrs": ["10.0.0.0/24"], "vlan": "10"},
    {"name": "internal", "cidrs": ["10.0.1.0/24"]}
  ]
}
```

### Bulk DNS / AXFR

`POST /engagements/{id}/topology/ingest/dns` — records → hosts grouped into `/aggregate_prefix` segments (default `/24`), `external_key=dns:{ip}`, no ports (max 20000):

```json
{
  "source": "axfr",
  "aggregate_prefix": 24,
  "records": [
    {"name": "web.lab", "ip": "10.1.2.10"},
    {"hostname": "db.lab", "ip": "10.1.2.11"}
  ]
}
```

### Record action

`POST /vectors/{vector_id}/actions`

```json
{
  "summary": "nmap -sV 10.0.0.0/24 — filtered",
  "body_json": {"tool": "nmap", "result": "filtered"},
  "evidence_refs": [{"kind": "file", "value": "nmap-dmz.xml"}],
  "idempotency_key": "optional-unique-key"
}
```

### Record finding / issue

`POST /vectors/{vector_id}/findings`

```json
{
  "title": "SMB 445 open on 10.0.0.12",
  "summary": "host responds on 445",
  "severity": "medium",
  "kind": "vuln",
  "cve_id": "CVE-2017-0144",
  "host_id": 1,
  "port_id": 2,
  "component": "samba",
  "body_json": {},
  "evidence_refs": [{"kind": "url", "value": "https://ticket/123", "note": "SOC"}],
  "technique_id": null,
  "remediation": "Filter SMB 445 at edge; alert on unexpected 445 from untrusted nets"
}
```

`kind`: `vuln|misconfig|exposure|weak_cred|info` (default `info`). `status` default `open`. Bind `host_id`/`port_id` at create when known.

`evidence_refs[].kind`: `url|ticket|file|note|other` — stored under `body_json.evidence_refs`, surfaced in soc-handoff.

### Observation / honeypot conventions (no separate entities)

- Sensor/observation noise → finding `kind=info` with `body_json.sensor_id` and optional `body_json.counts`.
- Honeypot / credential-status notes → same finding or action `body_json.honeypot` / `body_json.cred_status` (string), not new tables.

Prefer a short defender/SOC-facing `remediation` on each finding. If the fix is not ready yet, omit it and set later:

`PATCH /findings/{finding_id}/remediation`

```json
{"remediation": "Filter SMB 445 at edge; alert on unexpected 445 from untrusted nets"}
```

Close / classify the issue in-product (not tickets):

`PATCH /findings/{finding_id}/issue`

```json
{"status":"remediated","fix_note":"patched + verified"}
```

`status`: `open|remediated|accepted|false_positive`. First transition to `remediated`/`accepted` auto-sets `verified_at` if omitted. Lists: `GET /vectors/{id}/findings?status=&kind=` · `GET /engagements/{id}/findings?status=&kind=&host_id=`.

### SOC handoff

Before exporting to SOC:

`GET /vectors/{vector_id}/soc-handoff?status=open|remediated|all&kind=`

Default `status` omits closed and requires non-empty `remediation`. Each row includes `kind`, `status`, `cve_id`, `host_id`, `port_id`, and `tactic_ids[]` from ATT&CK.

### Advance phase

`POST /vectors/{vector_id}/advance`

```json
{}
```

or

```json
{"skip_reason": "ROE blocks external scanning this window"}
```

### Fork approach (same phase)

`POST /vectors/{vector_id}/approaches`

```json
{
  "name": "osint",
  "reason": "ports filtered",
  "mark_parent_dead_end": true
}
```

- Default `mark_parent_dead_end: true` — parent frozen as `dead_end`.
- Set `false` — parent becomes `superseded` (not left active). At most one `active` approach per vector.
- Phase advance reuses the phase `main` approach (no spam rows).

### Dead-end / activate

`POST /vectors/{vector_id}/approaches/{approach_id}/dead-end`

```json
{"reason": "credential spray locked out"}
```

Cannot dead-end the **current** active approach (409) — fork or activate another first.

`POST /vectors/{vector_id}/approaches/{approach_id}/activate` — body empty; target may be `active` or `superseded` (not `dead_end`). Activating demotes other actives to `superseded`.

### Ledger tail

`GET /vectors/{vector_id}/ledger?limit=50`

## Errors

| Code | Meaning | Agent response |
|------|---------|----------------|
| 400 | Bad input (empty fields, unknown phase/type) | Fix JSON; re-read cheat sheet |
| 404 | Missing engagement/vector/approach | Check ids from create/orientation |
| 409 | Conflict (no evidence, dead_end write, inactive vector, jump) | Record action/finding, fork, or `skip_reason`; do not invent skips |

Error body: `{"error":"..."}`.

## Do not

- Do not treat Behemoth as an attack executor — tools run elsewhere; only log results here.
- Do not call CTI CRUD (`/kill-chain`, `/attack`, `/diamond`) unless you need reference graph links for findings.
- Do not expect methodology catalog data — `GET /methodology/domains|skills` returns `[]` until an importer exists.
- Do not retreat or jump phases; do not write to `dead_end` approaches.
- Do not write duplicate per-tactic remediations — one `remediation` per finding is enough; SOC handoff attaches `tactic_ids`.
- Do not expect Behemoth to kill-switch tools by default — RoE is soft via orientation unless `BEHEMOTH_ROE_HARD_GATES=true` (then advance is blocked).

## MCP (stdio)

```bash
cargo run --bin behemoth-mcp
# Cursor mcp.json: command + env BEHEMOTH_BASE / BEHEMOTH_API_KEY
```

Tools: `ping`, `orientation`, `append_action`, `append_finding`, `advance`, `list_approaches`, `fork_approach`, `topology_upsert`, `ingest_endpoints`, `get_graph`, `export_engagement`.

## Optional CTI (reference only)

If linking findings to ATT&CK / kill chain / diamond, create records under `/attack/*`, `/kill-chain/phases`, `/diamond/events` first, then pass ids on findings. Not required for the core agent loop.
