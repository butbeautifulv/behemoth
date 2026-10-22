# Phases 16–23 — network topology + operator graph

Shipped together on branch `behemoth/phase-16-topology-schema` (full slice).

## Scope

- Migration `007_topology.sql` + domain/store/API
- Batch upsert + nmap XML ingest
- Finding↔asset bind, orientation topology summary, soft RoE scope hints
- Graph JSON/Mermaid + footholds
- In-repo `/ui` operator graph
- Tests + smoke + docs

## Acceptance

```bash
cargo test
./scripts/smoke-behemoth.sh
./scripts/load-behemoth.sh
```

## Docs

- [topology.md](../topology.md)
- Master plan rows 16–23
