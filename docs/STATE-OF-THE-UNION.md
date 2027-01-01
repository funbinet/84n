# State of the Union

Last updated: 2026-01-01 (session: v2.0.0 implementation complete)

## Baseline
- Branch: `main` (clean before this session).
- v1.5.0 is the current runnable baseline: Rust/Axum API + Vite/React UI + SQLite + 11 phase Python scripts.
- Evidence: `README.md:24-35` ("Linux (Arch + Debian/Ubuntu..." / "Runtime Local web app (`0.0.0.0:8411`)" / "Orchestration 11 phase scripts..." / "No container runtime is used.").

## What changed this session
- Created agent guardrails: `AGENTS.md`, `.skills/84n-guard/SKILL.md` (ticket: V2-T000).
- Created docs-first re-engineering package: `docs/84n-reengineering-reading-report.md`, `docs/84n-reengineering-design.md`.
- Created release plans: `docs/releases/v2.0.0-plan.md`, `docs/releases/v3.0.0-plan.md`, `docs/releases/v3.5.0-plan.md`.
- Created machine-readable ticket seeds: `docs/tickets/V2-T000.yaml`..`V2-T010.yaml`, `V3-T000.yaml`, `V35-T000.yaml`.
- Added release-gate CI skeleton: `.github/workflows/ci.yml` (docs/build checks; heavier gates become blocking as code lands per ticket).
- Expanded blueprints 00-24 (append-only index preserved; new authoritative blueprints added).
- Rewrote `docs/README.md` and `README.md` to point at the v2+ program while preserving the v1.5.0 baseline truth.

## In flight / blocked
- No runtime code changed. v1.5.0 remains the only runnable release.
- `engine/crates/e84n-storage/src/lib.rs` migration 004 uses `ALTER TABLE` without idempotent guards; tests not executed in this session (known risk from prior state docs / compile-surface concern).
- Subagent credit limit prevented delegated full-file audits; this session completed direct evidence-based audit for critical engine/script/UI contracts.

## Next agent must do first
1. Read `AGENTS.md`, `.skills/84n-guard/SKILL.md`, this file, then `docs/releases/v2.0.0-plan.md`.
2. Take `docs/tickets/V2-T001.yaml` (schema/migrations) on a `release/v2.0.0` branch; do not touch phase scripts.
3. Run `cargo test --manifest-path engine/Cargo.toml` and record result before editing code; fix only ticket-scoped failures.
4. Keep v1.5.0 runnable: any new v2 behavior lands behind compatibility paths/flags until v2 acceptance passes.

## Session 2026-01-01 (v2.0.0 implementation started)
- Documentation pass added `changelog/v2.0.0.md`, `docs/END-TO-END-TESTING.md`,
  `docs/PHASE-SCRIPTS-REENGINEERING.md`, and
  `docs/adr/0001-v2-runtime-storage-sqlite-with-postgres-ddl.md`.
- Em dashes removed from the docs created in the V2-T000 pass.
- Part A docs committed; Parts B (engine/storage/API) and C (UI/deploy/CI/E2E)
  are in progress.
- Baseline gate result before editing: `cargo test --manifest-path engine/Cargo.toml`
  failed in `e84n-storage` test initializer due to missing `RunResult` fields.


## Session 2026-01-01 (v2.0.0 complete)
- Implemented v2 storage migration 005 with idempotent tracking and down migration,
  Postgres DDL port, Argon2id auth, HS256 JWT access/refresh sessions, RBAC,
  tenant isolation, encrypted credentials, hash-chained audit, target dossier graph,
  orchestrator state machine, egress broker policy, scoped artifacts, and v1 compat auth.
- Added owner/operator/viewer user and tenant administration endpoints.
- Added UI login, token handling, 401/logout, Dossier screen behind V2_DOSSIER_UI,
  WebSocket auth token query, owner-only terminal gate.
- Added Dockerfile, compose stack, Caddy TLS config, CI jobs, phase manifest and
  result schemas.
- `scripts/e2e-v2.sh` passes all v2 scenarios including restart persistence.
- Commit pushed to main: f76e29e (and follow-up docs commit).
- Next: v3.0.0 platform implementation (AI operator, workers/leases, provider
  egress plugins, reports/console, observability/Helm) then v3.5.0 lethal.
