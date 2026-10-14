# Behemoth — master plan (deterministic pentest ledger)

## Product invariant

Pentest AI agent must not wander empty→empty. It opens engagement + attack vector, writes phase/approach-bound actions/findings, advances only via FSM, and can fork approaches when a try fails (history retained as dead_end). Orientation is the source of truth. Engagement topology (hosts/ports/segments/links) is maintained alongside vectors for operator movement graphs.

## Status

| Phase | Status |
|-------|--------|
| 00–06 ledger v1 | done |
| 07 mcp-surface | done — subsumed by pre-deploy 37 (`behemoth-mcp`) |
| 08 unit tests expand | done |
| 09 approach branching | done |
| 10 docker non-root | done |
| 11 standalone private git | done |
| 12 docs refresh | done |
| 13 finding remediations / SOC handoff | done — [phase-13-finding-remediation.plan.md](phase-13-finding-remediation.plan.md) |
| 14 structured Engagement RoE v1 | done — [phase-14-roe-v1.plan.md](phase-14-roe-v1.plan.md) |
| 15 harden / test / load | done — [phase-15-harden-verify.plan.md](phase-15-harden-verify.plan.md) |
| 16 topology-schema | done — [phase-16-23-topology.plan.md](phase-16-23-topology.plan.md) |
| 17 topology-api | done |
| 18 topology-ingest | done |
| 19 finding-asset-bind | done |
| 20 graph-projection | done |
| 21 movement-overlay | done |
| 22 operator-graph-ui | done |
| 23 harden-topology | done |
| 24 issue-schema (008) | done — Finding kind/status/CVE + indexes |
| 25 issue-api | done — append/PATCH issue/list filters + tests |
| 26 host-components (009) | done — upsert/list + host aggregate |
| 27 orientation/handoff/agents | done — `issues{}`, handoff query, AGENTS loop |
| 28 ui-overlay | done — host aggregate panel + open_issue badge |
| 29 inventory harden | done — smoke + [docs/inventory.md](../inventory.md) |
| 30 auth Bearer API key | done — `BEHEMOTH_API_KEY` / `REQUIRE_AUTH_READ` |
| 31 backup/restore | done — [docs/ops/backup-restore.md](../ops/backup-restore.md) |
| 32 metrics /version | done — `GET /metrics`, `GET /version` |
| 33 helm/k3s | done — `deploy/k8s/behemoth/` + [docs/deploy/behemoth-k3s.md](../../../../docs/deploy/behemoth-k3s.md) |
| 34 dense-lab seed | done — `scripts/seed-dense-lab.sh` |
| 35 RoE hard gates | done — `BEHEMOTH_ROE_HARD_GATES` on advance |
| 36 engagement export | done — `GET /engagements/{id}/export` |
| 37 MCP surface | done — `behemoth-mcp` stdio → HTTP |
| 38 verify gate | done — cargo test / smoke / helm template |
| 40a hostname alias | done — `name` → `hostname` on create/upsert host |
| 40b docs links/cidrs | done — AGENTS + smoke segment links |
| 40c segments ingest | done — `POST …/ingest/segments` |
| 41a–b MCP HTTP | done — `POST /mcp` Streamable HTTP + shared catalog |
| 41c P30 redeploy | done — image `behemoth:p30-20261013`, helm rev4, Recreate strategy, MCP.md on P30 |
| 42a–b DNS/AXFR | done — `dns_records_to_upsert` + `POST …/ingest/dns` |
| 43a evidence_refs | done — action/finding + soc-handoff |
| 43b report.md | done — `GET …/report.md` |
| 43c UI URL filters | done — `?severity=&kind=&segment=` |
| 43d conventions | done — observation/honeypot in AGENTS |
| 44a focus migration | done — `010_focus_vector` + Rust backfill/shelve orphans |
| 44b focus API | done — `POST …/focus`, create_vector supersede |
| 44c write gates | done — actions/findings/advance/fork/presence → focus only |
| 44d eng orientation | done — `GET …/orientation`, export `focus_vector_id` |
| 44e MCP focus | done — `engagement_status`, `set_focus` |
| 44f focus verify | done — tests + smoke + AGENTS #11 |
| 45a attack proj | done — `project_attack_graph` |
| 45b attack HTTP | done — `GET /vectors/{id}/attack-graph` |
| 45c attack MCP | done — `get_attack_graph` |
| 45d attack UI | done — Topology\|Attack path `?mode=` |
| 45e attack verify | done — [docs/attack-path.md](../attack-path.md) |
| 45f P30 redeploy | done — image `behemoth:p30-20261013b`, helm rev5, AGENTS/MCP/attack-path sync |
| 46 agents playbook API | done — `GET /agents` + `/agents.md` + MCP `get_agents`; P30 `behemoth:p30-20261013c` rev6; host AGENTS.md removed |

## Defaults

- REST axum; Turso local (`BEHEMOTH_DB`)
- Private GitHub: https://github.com/butbeautifulv/behemoth
- Runtime image: distroless nonroot uid 65532
- Sync domain/FSM; async IO only
- Thin in-repo topology UI at `/ui` (not a full SOC console)

## Verify

```bash
cargo test
./scripts/smoke-behemoth.sh
./scripts/load-behemoth.sh
docker build -t behemoth:local .
helm template behemoth ../../deploy/k8s/behemoth --set apiKey=dev >/dev/null
./scripts/seed-dense-lab.sh   # against a running server
```

## Out of scope

Turso Cloud, Veneno/egregore/cxado wiring, BloodHound identity graph, cloud Cartography, OT conduits, credential loot, continuous scanner daemon, bulk Anthropic import, phase retreat/jump, mTLS, UI write forms, full Nexus kaniko loop.
