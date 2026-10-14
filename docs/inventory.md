# Behemoth — inventory + issue ledger (CMDB-lite)

Engagement-scoped asset inventory and fix lifecycle on top of the existing **Finding** row. Not ServiceNow, not NVD sync, not tickets.

## Model

| Concept | Storage | Notes |
|---------|---------|--------|
| Issue | `finding` + columns from migration `008` | `kind`, `status`, CVE/CWE, `component`, `fix_note`, `verified_at` |
| Component | `topo_host_component` (`009`) | UNIQUE `(host_id, kind, name)`; kinds `os\|package\|service\|cert\|other` |
| Asset bind | `finding.host_id` / `port_id` | Set on `AppendFinding` or `PATCH .../asset` |

### Finding kind / status

- **kind:** `vuln` · `misconfig` · `exposure` · `weak_cred` · `info`
- **status:** `open` · `remediated` · `accepted` · `false_positive`

`remediation` remains the SOC-facing text. `status` + `fix_note` / `verified_at` track in-product fix lifecycle. Soft rule: remediate without remediation text is allowed; orientation `open_without_remediation` counts **open** findings only.

## API

```text
POST /vectors/{id}/findings          # + kind, status?, cve_id, cwe_id, component, host_id, port_id
PATCH /findings/{id}/issue           # status, fix_note, verified_at, kind, cve/cwe/component
PATCH /findings/{id}/remediation     # unchanged
GET  /vectors/{id}/findings?status=&kind=
GET  /engagements/{id}/findings?status=&kind=&host_id=
POST/GET /hosts/{id}/components
GET  /hosts/{id}                     # host + addresses + ports + components + open_findings
GET  /vectors/{id}/soc-handoff?status=open|remediated|all&kind=
GET  /vectors/{id}/orientation       # + issues{}
```

Graph host nodes expose `meta.open_issue_count` for the operator UI badge.

## Agent loop

1. Upsert topology (hosts/ports) and components as you inventory.
2. Append findings with `kind` + host/port bind + optional CVE.
3. Write `remediation` when the SOC text is ready.
4. When fixed in-lab, `PATCH .../issue` → `remediated` (or `accepted` / `false_positive`).
5. Re-read orientation `issues` for open debt; filter handoff by `status`/`kind`.

## Mapping (short)

- **NIST CSF ID.AM** — host/component inventory currency via `first_seen`/`last_seen` and `source`.
- **Vuln enumeration** — `kind=vuln` + `cve_id` on findings; no external NVD daemon in v1.

## Out of scope (v1)

NVD sync, scanners, tickets/SLA, SBOM, `component_id` FK, hard FSM gates on open issues, batch issue import.
