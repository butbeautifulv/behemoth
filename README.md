# Behemoth

Deterministic **pentest AI ledger**: engagement → attack vector → approach branches → phase-bound actions/findings → FSM advance, plus engagement **network topology** (hosts/ports/segments/links) and operator graph (`/ui`).

**Agent entrypoint (canonical):** `GET {BEHEMOTH_BASE}/agents` or `GET {BEHEMOTH_BASE}/agents.md` (also MCP `get_agents`). Repo [AGENTS.md](AGENTS.md) is the build input embedded in the binary — not a host-disk source of truth.

Private repo: https://github.com/butbeautifulv/behemoth  
Master plan: [docs/plans/behemoth_master.plan.md](docs/plans/behemoth_master.plan.md)

## Product invariants

1. Open an **engagement**, then an **attack vector** (objective + ordered phase `plan`).
2. Exactly one **current phase** and one **active approach** per vector.
3. Every `action` / `finding` is bound to `(engagement, vector, phase, approach)`.
4. `POST /vectors/{id}/advance` needs ≥1 action/finding on the **active approach** (or `skip_reason`). No phase jumps/retreat.
5. If a try fails, **fork** a sibling approach (history kept as `dead_end`).
6. Read **orientation** before each step.

Advance / write without evidence → **409**.

## Async contract

- **Sync:** `domain/*`, `application/fsm`, `application/approach`, `application/validate`
- **Async:** Turso store, application services (IO), axum handlers, `#[tokio::test]`

## Agent loop

```text
POST /engagements
POST /engagements/{id}/vectors
loop:
  GET  /vectors/{id}/orientation
  POST /vectors/{id}/actions
  POST /vectors/{id}/findings          # optional
  POST /vectors/{id}/approaches        # fork if current try failed
  POST /vectors/{id}/advance
```

Canonical phases: `pre_engagement` → `threat_modeling` → `reconnaissance` → `enumeration` → `vulnerability_analysis` → `exploitation` → `post_exploitation` → `objectives` → `reporting`

## Approach branching

| Endpoint | Role |
|----------|------|
| `POST /vectors/{id}/approaches` | Fork (`name`, `reason`, `mark_parent_dead_end` default true) |
| `POST .../approaches/{aid}/dead-end` | Freeze branch with reason |
| `POST .../approaches/{aid}/activate` | Switch among non-dead approaches |
| `GET .../approaches` | List + entry counts |
| Orientation | `active_approach` + `approaches[]` (includes dead_ends) |

## Architecture (DDD)

| Layer | Path |
|-------|------|
| Domain | `src/domain/` |
| Application | `src/application/` |
| Infrastructure | `src/infrastructure/turso/` |
| Interfaces | `src/interfaces/http/` |

DB: crate `turso`, env `BEHEMOTH_DB` (default `./data/behemoth.db`). Migrations at boot. No ATT&CK/skills seed.

## Run locally

```bash
cargo test
cargo run
./scripts/smoke-behemoth.sh
./scripts/load-behemoth.sh   # server up, or script starts ephemeral on :3010
```

```bash
BEHEMOTH_DB=./data/behemoth.db BEHEMOTH_BIND=127.0.0.1:3000 cargo run
curl -sf http://127.0.0.1:3000/ready
open http://127.0.0.1:3000/ui        # engagement list
open http://127.0.0.1:3000/ui/e/1    # workspace — click segment/host to expand; Edges slider
open http://127.0.0.1:3000/ui/cti    # CTI catalog (ATT&CK, kill-chain, …)
```

Topology + inventory (CMDB-lite findings as issues): [docs/topology.md](docs/topology.md) · [docs/inventory.md](docs/inventory.md) · [AGENTS.md](AGENTS.md).

## Docker (non-root)

Image runs as uid **65532** (`debian:bookworm-slim` nonroot; `/data` pre-chowned for named volumes). `.dockerignore` excludes `target/`, `data/`, `.git`, tests/scripts/docs.

```bash
docker build -t behemoth:local .
docker run --rm -u 65532:65532 -p 3000:3000 \
  -v behemoth-data:/data behemoth:local
# or
docker compose up --build
```

Bind-mount note: ensure the host directory is writable by uid 65532 (`chown 65532:65532 ./data`).

## REST map

Health: `GET /health`, `GET /ready`  
CTI: `/kill-chain/phases`, `/attack/tactics|techniques`, `/diamond/events`  
Ledger: `/engagements`, `/vectors/{id}`, `/actions`, `/findings`, `/advance`, `/ledger`, `/orientation`  
RoE: structured `roe_json` (RoeV1) on engagement; orientation exposes `roe` + `roe_gaps` (soft, no hard gates)  
Remediation / SOC: `PATCH /findings/{id}/remediation`, `GET /vectors/{id}/soc-handoff`  
Approaches: `/vectors/{id}/approaches` (+ dead-end / activate)  
Methodology (empty): `GET /methodology/domains|skills`

## Methodology import (later)

Upsert from `refs/Anthropic-Cybersecurity-Skills/index.json` into methodology tables — path + frontmatter only, not skill body. Authorized use only.

## Verify

```bash
cargo test && cargo build
./scripts/smoke-behemoth.sh
./scripts/load-behemoth.sh          # concurrent HTTP (starts ephemeral :3010 if needed)
docker build -t behemoth:local .
```

Load knobs: `LOAD_N=32`, `BEHEMOTH_BASE`, `BEHEMOTH_BIND`, `BEHEMOTH_DB`.

## License

MIT — see [LICENSE](LICENSE). Anthropic Cybersecurity Skills corpus remains external (Apache-2.0).


## Auth / ops (pre-deploy)

| Env | Default | Meaning |
|-----|---------|---------|
| `BEHEMOTH_API_KEY` | unset | When set, mutating HTTP requires `Authorization: Bearer …` |
| `BEHEMOTH_REQUIRE_AUTH_READ` | `false` | Gate GET APIs too (except health/ready/metrics/version/ui/static) |
| `BEHEMOTH_ROE_HARD_GATES` | `false` | When true, `advance` returns 409 if RoE expired / outside window |
| `BEHEMOTH_DB` | `./data/behemoth.db` | SQLite path |
| `BEHEMOTH_BIND` | `127.0.0.1:3000` | Listen address |

- Backup/restore: [docs/ops/backup-restore.md](docs/ops/backup-restore.md) · `./scripts/backup-behemoth.sh`
- Dense lab seed: `./scripts/seed-dense-lab.sh` (needs running server)
- Metrics: `GET /metrics` · version: `GET /version`
- Export: `GET /engagements/{id}/export`
- Helm: chart in monorepo `deploy/k8s/behemoth/` — see [docs/deploy/behemoth-k3s.md](../../docs/deploy/behemoth-k3s.md) when used as cxado submodule
- MCP: `cargo run --bin behemoth-mcp` (stdio; `BEHEMOTH_BASE` + optional `BEHEMOTH_API_KEY`)

Example `.env`: [`.env.example`](.env.example)
