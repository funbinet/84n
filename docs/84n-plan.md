<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Plan

**Project:** 84N  
**Workspace:** `/home/iturn/84n`  
**Status:** Transition blueprint  
**Platform:** Linux (Docker-capable systems only)

---

## 1. Purpose

This plan describes how 84N will be built as a new Rust + Vite/React + Docker system. It is a transition document: it maps the move from the legacy Loute codebase to the 84N target defined by the standalone blueprints.

**Document boundary:**
- `docs/84n-plan.md` = transition plan (may reference Loute as migration source).
- `blueprints/*.md` = standalone 84N specifications (no Loute references).
- `README.md` = 84N project readme (no Loute references).

## 2. Target Outcome

Deliver a fully functional 84N v1 that:

- Runs on Linux via Docker with `docker compose up --build -d`.
- Serves UI at `http://localhost:8411`.
- Uses Rust for engine/API/execution and Vite + React + TypeScript for UI.
- Persists data in `./data`.
- Loads 11 phases and 241 capabilities.
- Executes operations with live logs, raw output, parsed findings/assets.
- Saves reports and supports autosave.
- Uses 84N brand system, dark default mode, light toggle.

## 3. Source Baseline (Loute Reference)

Loute is the reference implementation for capability model and operational intent. Key baseline facts:

- Flutter/Dart UI + Rust core via flutter_rust_bridge.
- 241 capabilities in 11 phases (`capabilities.toml.txt`).
- Argv-only command runner in Rust.
- Parsers and normalizer exist but UI/report wiring has gaps.
- Report persistence and autosave not fully integrated in capability flow.
- Connectivity false-positive alert in tools flow.

These gaps are fixed in 84N by design; they are not carried forward.

## 4. 84N Target Stack

| Layer | Target |
|---|---|
| Engine | Rust (Tokio) |
| API | Axum REST + WebSocket |
| UI | Vite + React + TypeScript |
| DB | SQLite |
| Artifacts/reports | Filesystem under `/app/data` |
| Packaging | Docker + Docker Compose |
| Platform | Linux only |

## 5. Repository Target

```text
84n/
  README.md
  docker-compose.yml
  .env.example
  .gitignore
  docs/
    84n-plan.md
  blueprints/
    00-overview.md ... 12-showcase.md
  assets/brand/
  engine/                  # Rust workspace
  ui/                      # Vite + React + TS
  deploy/                  # Dockerfile, entrypoint, tool install
  scripts/
  data/                    # runtime volume (gitignored)
```

## 6. Seven Phases

### Phase 1 - Foundation & Workspace
**Goal:** Initialize 84N workspace, git, docs, blueprints, skeleton.

- Git init, remotes: origin GitHub, codeberg.
- Standalone blueprints and README (no Loute references).
- Scaffold `engine/`, `ui/`, `deploy/`, `scripts/`.
- Base `docker-compose.yml`, `.env.example`, `.gitignore`.
- Brand assets in place.

**Exit:** repo structure complete; compose config validates; docs complete.

### Phase 2 - Rust Engine Core
**Goal:** Port/refactor core execution engine into 84N Rust workspace.

- Catalog loader/validator (241 capabilities).
- Domain models: phase/capability/operation/input/plan/run/parse.
- Dispatcher: placeholder + wordlist resolution, argv planning.
- Runner: Tokio process exec, timeout, capture, exit classification.
- Parsers + normalizer.
- SQLite migrations and repositories.

**Exit:** `cargo test` passes; CLI/harness can dry-run and execute operations.

### Phase 3 - API & Realtime
**Goal:** Expose engine through REST + WebSocket.

- Axum API v1 endpoints.
- WebSocket run events (stdout/stderr/status/parsed/completed).
- Job manager, cancellation.
- Report save/export endpoints.
- Settings/providers/wordlists endpoints.

**Exit:** API contract tests pass; run can be executed and streamed end-to-end.

### Phase 4 - Vite/React UI
**Goal:** Build full 84N UI with layout parity and 84N design system.

- Vite + React + TypeScript app shell.
- Dark default, light toggle near settings.
- Capability workspace: inputs, execution log, raw/findings/assets.
- Save button (Raw/Findings/Assets/All) and autosave setting.
- Reports, settings, providers/tools, jobs/history screens.

**Exit:** UI runs against API; execution/output/save flow works.

### Phase 5 - Docker & Tooling
**Goal:** Linux Docker-first portability with full tool access.

- Multi-stage Dockerfile (UI build, Rust build, runtime tools).
- `docker-compose.yml` default service `84n`, port `8411:8411`.
- `./data:/app/data` persistence.
- Privileged/caps/seccomp/apparmor defaults for tool support; no profiles.
- Tool manifest/install layer.

**Exit:** clean clone -> compose up -> UI at 8411 -> data persists.

### Phase 6 - Parity & Migration Validation
**Goal:** Validate 84N against full capability model and fix gaps.

- Import all 241 capabilities.
- Smoke matrix across all 11 phases.
- Verify archive-mining and other representative operations.
- Report/export/settings/provider parity.
- Linux-only runtime checks.

**Exit:** parity checklist passes; critical flows green.

### Phase 7 - Hardening & Release
**Goal:** Stabilize, test, document, prepare v1.

- Rust unit/integration, API contract, UI e2e, Docker smoke.
- Performance baseline (startup, idle RAM/CPU).
- Security checks: input validation, path sandboxing, no shell exec.
- Final docs update; remove this plan file before/at first public working release commit per owner decision.
- First working commit (no Loute mention), no push.

**Exit:** 84N v1 functional and release-ready.

## 7. Port Contract

| Item | Value |
|---|---|
| Default bind | `0.0.0.0:8411` |
| Host URL | `http://localhost:8411` |
| Container port | `8411` |
| Env | `E84N_BIND=0.0.0.0:8411` |

## 8. Git/Release Rules

- Remotes: `origin=https://github.com/funbinet/84n.git` (main), `codeberg=https://codeberg.org/funbinet/84n.git`.
- No push until explicitly requested.
- Commits must not mention Loute.
- First working commit happens after 84N is functional.
- `docs/84n-plan.md` may be removed after transition is complete.

## 9. Risks

| Risk | Mitigation |
|---|---|
| Tool availability in container | Tool manifest, install checks, provider diagnostics |
| Broad container privileges | Trusted Linux host only; document clearly |
| Parser/output regressions | Fixture tests, parsed-output API contract |
| Scope creep | Same layout, execution correctness first |
| Port conflicts | Configurable `E84N_BIND` |