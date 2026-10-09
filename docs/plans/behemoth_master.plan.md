# Behemoth — master plan (deterministic pentest ledger)

## Product invariant

Pentest AI agent must not wander empty→empty. It opens engagement + attack vector, writes phase/approach-bound actions/findings, advances only via FSM, and can fork approaches when a try fails (history retained as dead_end). Orientation is the source of truth.

## Status

| Phase | Status |
|-------|--------|
| 00–06 ledger v1 | done |
| 07 mcp-surface | deferred |
| 08 unit tests expand | done |
| 09 approach branching | done |
| 10 docker non-root | done |
| 11 standalone private git | done |
| 12 docs refresh | done |

## Defaults

- REST axum; Turso local (`BEHEMOTH_DB`)
- Private GitHub: https://github.com/butbeautifulv/behemoth
- Runtime image: distroless nonroot uid 65532
- Sync domain/FSM; async IO only

## Verify

```bash
cargo test
./scripts/smoke-behemoth.sh
docker build -t behemoth:local .
```

## Out of scope

MCP, Turso Cloud, auth, UI, Veneno/egregore, bulk Anthropic import, phase retreat/jump.
