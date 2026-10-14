# Behemoth MCP (Streamable HTTP)

Primary path for field agents: **in-cluster Streamable HTTP**, not a local cargo binary.

## Endpoint

- `POST {BEHEMOTH_BASE}/mcp`
- Stateless JSON-RPC (MCP protocol **2025-11-25** compatible). No `Mcp-Session-Id`.
- Auth: same as REST — `Authorization: Bearer <BEHEMOTH_API_KEY>` when the key is set.
- Optional Origin allowlist: `BEHEMOTH_MCP_ORIGIN=https://cursor.example,https://claude.ai` (comma-separated). Missing Origin is allowed (non-browser clients).

## Smoke

```bash
curl -sS -X POST "$BEHEMOTH_BASE/mcp" \
  -H "Authorization: Bearer $BEHEMOTH_API_KEY" \
  -H "content-type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'

curl -sS -X POST "$BEHEMOTH_BASE/mcp" \
  -H "Authorization: Bearer $BEHEMOTH_API_KEY" \
  -H "content-type: application/json" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
```

## Cursor / Claude remote config (example)

```json
{
  "mcpServers": {
    "behemoth": {
      "url": "http://<p30-host>:30310/mcp",
      "headers": {
        "Authorization": "Bearer <key-from-credentials.txt>"
      }
    }
  }
}
```

Exact client field names vary; point the MCP URL at `/mcp` and send Bearer.

## Stdio fallback (local only)

```bash
BEHEMOTH_BASE=http://127.0.0.1:3000 BEHEMOTH_API_KEY=… cargo run -p behemoth --bin behemoth-mcp
```

Same tool catalog as HTTP. Prefer `/mcp` on P30.

## Playbook + focus tools

| Tool | Purpose |
|------|---------|
| `get_agents` | Canonical AGENTS playbook (`GET /agents`); call before engagement work |
| `engagement_status` | Engagement orientation: `focus_vector_id`, vectors, blockers |
| `set_focus` | Hard depth-first focus (`reason` ≥20 chars); unshelves target |
| `get_attack_graph` | Vector MITRE/approach graph (same as `GET /vectors/{id}/attack-graph`) |

Also: public `GET /agents.md` (raw markdown) and `GET /version` → `agents_sha256` for cache. Use `engagement_status` before creating another vector. Busy focus → supersede via REST create_vector or `set_focus` after shelving. See [docs/attack-path.md](../attack-path.md) and AGENTS rule #11.

## Spec notes

- [2025-11-25 transports](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) — Streamable HTTP, optional sessions.
- [2026-07-28 Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http) — protocol sessions removed; request-scoped.
