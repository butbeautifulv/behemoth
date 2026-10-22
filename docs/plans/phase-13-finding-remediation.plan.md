# Phase 13 — finding remediations for SOC (option B)

## Scope

- Optional `remediation` on findings (POST + PATCH).
- `GET /vectors/{id}/soc-handoff` — findings with remediation + `tactic_ids` from CTI.
- Orientation: `findings_without_remediation[]`.
- Agent playbook + smoke coverage.

## Out of scope

- Per-tactic upsert / vector_tactic_remediation
- Auto-generated fix text, DefectDojo/SIEM push, auth, MCP

## Files

- `migrations/005_remediation.sql`
- `src/domain/ledger.rs`, `src/domain/remediation.rs`
- `src/infrastructure/turso/{migrate,store}.rs`
- `src/application/{services,validate}.rs`
- `src/interfaces/http/routes.rs`
- `scripts/smoke-behemoth.sh`, `AGENTS.md`, `README.md`

## Acceptance (commands)

```bash
cargo test
./scripts/smoke-behemoth.sh
```

## Docs to touch on merge

- This file + master plan status → `done` with merge SHA
- `AGENTS.md`, `README.md`
