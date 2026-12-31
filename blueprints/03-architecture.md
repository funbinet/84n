<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 03 - Architecture

## Architectural Style

84N is a local-first host-run monolith:

- Rust engine serves REST API, WebSocket events, and static UI assets.
- React UI consumes API/WS.
- SQLite stores state; filesystem stores reports/artifacts.
- Tool providers execute as local subprocesses on the host.

## Runtime Diagram

```text
┌──────────────────────────────────────────────────────────────┐
│ Browser UI (Vite/React)                                      │
│ Dashboard | Capability | Logs | Providers | Reports          │
└───────────────┬──────────────────────────────┬───────────────┘
                │ REST JSON                    │ WebSocket
                ▼                              ▼
┌──────────────────────────────────────────────────────────────┐
│ 84N Engine (Rust / Axum / Tokio)                             │
│  Catalog   Planner   Runner   Parser/Normalizer              │
│  Providers Credentials Settings Reports Jobs/WS              │
│  SQLite + filesystem persistence                             │
└───────────────┬──────────────────────────────────────────────┘
                │ argv-only subprocess (no shell command strings)
                ▼
┌──────────────────────────────────────────────────────────────┐
│ Host Linux runtime                                  │
│ system packages + installed provider binaries + wordlists    │
└──────────────────────────────────────────────────────────────┘
```

## Core Flows

### Plan and Execute

1. UI loads catalog phases/capabilities.
2. User selects capability and operation.
3. UI posts plan request with inputs.
4. Engine validates required inputs and resolves argv/placeholders.
5. UI posts run request.
6. Runner spawns provider binary with argv.
7. Stdout/stderr/status stream over WebSocket.
8. Parser normalizes findings/assets.
9. Run/result is persisted and visible in Logs/Reports.

### Provider Install

1. UI requests install for a provider binary.
2. Engine resolves binary alias/mapping.
3. Engine attempts install (pacman mapping, known release binary, fallback).
4. Result includes status/method/log/path.

## Process Boundaries

| Boundary | Rule |
|:---|:---|
| UI to Engine | HTTP/WS only |
| Engine to Tools | argv-only subprocess, no shell interpolation |
| Engine to Storage | SQLite + confined data/report directories |
| Credentials | Stored locally, injected as process env for runs |

## Concurrency

- Tokio async runtime for API and process management.
- Per-run output streaming channels.
- Run lifecycle tracked as queued/running/completed/failed.
- Output capped for safety.

## Key Paths

| Path | Responsibility |
|:---|:---|
| `engine/` | Rust engine and catalog |
| `ui/` | React UI |
| `deploy/` | Bundled wordlists/assets |
| `assets/brand/` | Logos |
| `blueprints/` | Design/implementation docs |
| `data/` | Runtime persistent data (host mount) |

## v2.0.0+ Addendum
See `blueprints/00-overview.md` and `blueprints/13-24` for the authoritative target architecture (multi-tenant dossier graph, orchestrator, egress/C2/AI, deployment, CI/DR). This file remains v1.5.0 baseline evidence.
