# Phase 14 — structured Engagement RoE v1 (soft)

## Scope

- `RoeV1` in `engagement.roe_json` (validate/normalize on create/patch)
- Legacy `scope_json.cidrs` import → targets; mirror scope from targets
- Orientation: `roe`, `roe_gaps`, `outside_roe_testing_window` blocker
- Soft only — no hard gates on vectors/actions

## Out of scope

Hard enforcement, CIDR membership vs action body, Signature/SoW, Veneno kill-switch

## Files

- `src/domain/roe.rs`
- `src/application/services.rs`, `src/domain/ledger.rs`
- `scripts/smoke-behemoth.sh`, `AGENTS.md`, `README.md`

## Acceptance (commands)

```bash
cargo test
./scripts/smoke-behemoth.sh
```

## Docs to touch on merge

- This file + master plan → `done` with merge SHA
