# Phase 15 — harden, test, load, fix

## Scope

- P0: per-vector idempotency + atomic advance (mutex-serialized)
- P1: approach reuse / activate supersede / block dead-end of active
- P2: CTI delete guards when findings reference; RoE PATCH full-replace regression
- Expanded `tests/api_surface.rs`, `tests/concurrency.rs`
- `scripts/load-behemoth.sh`

## Acceptance

```bash
cargo test
./scripts/smoke-behemoth.sh
./scripts/load-behemoth.sh
```

## Docs on merge

Master plan → done + SHA; AGENTS RoE full-replace + approach activate notes.
