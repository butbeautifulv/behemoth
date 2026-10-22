# Behemoth topology

Engagement-scoped network inventory and operator graph. Behemoth does **not** scan; agents upsert facts after offline recon.

## Entities

| Entity | Meaning |
|--------|---------|
| Segment | Zone / CIDR(s) / optional VLAN |
| Host | Asset with role/status/provenance |
| Address | ipv4 / ipv6 / hostname / dns (+ optional MAC) |
| Port | tcp/udp + service fingerprint |
| Link | segment↔segment or host↔host edge |
| HostPresence | vector foothold / target / pivot |
| IngestBatch | nmap/json upsert audit row |
| Finding | optional `host_id` / `port_id` |

## Collection mapping

Typical PTES loop → entities: host discovery → Host/Address; port enum → Port; boundaries → Segment/Link; vulns → Finding on asset; pivot → HostPresence.

NIST CSF ID.AM-1/3, ID.BE-5 and CISA BOD 23-01 style inventory: currency via `first_seen`/`last_seen`, provenance via `source` / ingest batch.

## API

See [AGENTS.md](../AGENTS.md). Operator UI: `GET /ui` (engagement list) → `GET /ui/e/{id}` (workspace). Graph: `GET /engagements/{id}/graph?format=json|mermaid`.

Bulk network endpoints (agent-friendly): `POST /engagements/{id}/topology/ingest/endpoints` with JSON `{endpoints:[{host,port,...}]}` — maps to Host/Address/Port via upsert (same as nmap ingest adapter).

## Deferred

AD/BloodHound identity graph, cloud Cartography, OT zone/conduit taxonomy, credential loot.
