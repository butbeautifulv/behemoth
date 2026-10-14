# Attack Path canvas

Operator view of one vector’s kill-chain / approach / MITRE graph. Complements (does not replace) the network topology canvas.

## UI

- URL: `/ui/e/{engagement_id}?mode=attack&vec={vector_id}`
- Header toggle: **Topology** | **Attack path** (same vector picker)
- Prefer the engagement **focus** vector (`is_focus` / `focus` badge). Writes stay gated to focus — see AGENTS rule #11.
- Aside: click a node for phase / approach / finding / technique meta.

## HTTP

```bash
GET /vectors/{id}/attack-graph?format=json
GET /vectors/{id}/attack-graph?format=mermaid
```

JSON shape matches topology graphs (`nodes[]`, `edges[]`) so the UI reuses dagre/elk layouts.

### Node kinds

| kind | meaning |
|------|---------|
| `vector` | Attack vector root |
| `phase` | Plan phase (`meta.current` highlights FSM position) |
| `approach` | Try at a phase (`active` / `dead_end` / `superseded`) |
| `finding` | Ledger finding |
| `technique` | ATT&CK technique id |
| `tactic` | ATT&CK tactic id |

### Edge kinds

`in_plan`, `plan_next`, `in_phase`, `fork`, `produced`, `uses`, `in_tactic` (optional `binds_host` when finding has `host_id`).

## MCP

Tool `get_attack_graph` `{ "vector_id": N }` → same JSON as `format=json`.

## Related

- Engagement focus: `GET /engagements/{id}/orientation`, `POST /engagements/{id}/focus`, MCP `engagement_status` / `set_focus`
- Topology (hosts/ports): `/ui/e/{id}?mode=topology` (default)
