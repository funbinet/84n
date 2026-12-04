<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 03 - Architecture

## 1. Architectural Style

84N uses a **local-first, service-oriented monolith** packaged in Docker:

- Rust engine process provides domain logic, API, realtime events, and static UI serving.
- Vite/React UI runs in browser and communicates via REST + WebSocket.
- SQLite and filesystem provide persistence.
- Security tools execute as local subprocesses inside the 84N container.

## 2. Component Diagram

```text
┌──────────────────────────────────────────────────────────────┐
│                      Browser (Vite/React UI)                 │
│  Dashboard | Capabilities | Runs | Reports | Settings        │
└───────────────┬──────────────────────────────┬───────────────┘
                │ REST / JSON                  │ WS events
                ▼                              ▼
┌──────────────────────────────────────────────────────────────┐
│                         84N Engine (Rust)                    │
│  API Layer                                                   │
│  - /api/v1 REST                                              │
│  - /api/v1/ws events                                         │
│                                                              │
│  Services                                                    │
│  - CatalogService      - ProviderService                     │
│  - PlanService         - WordlistService                     │
│  - RunService          - ReportService                       │
│  - ParseService        - SettingsService                     │
│  - NormalizeService    - AuditService                        │
│                                                              │
│  Storage                                                     │
│  - SQLite repositories                                       │
│  - Artifact/report filesystem                                │
└───────────────┬──────────────────────────────────────────────┘
                │ argv-only subprocess
                ▼
┌──────────────────────────────────────────────────────────────┐
│                    Tool Runtime (Linux container)            │
│ nmap curl dig waybackurls gau nuclei ffuf ...                │
└──────────────────────────────────────────────────────────────┘
```

## 3. Runtime Topology

### Production (Docker default)

- Single container `84n`
- Engine listens on `0.0.0.0:8411`
- UI static assets embedded/served by engine
- Volume mount: `./data:/app/data`
- Optional read-only wordlists mount: `./wordlists:/app/wordlists:ro`

### Development

- Rust engine: `cargo run` on `8411`
- Vite dev server: `5173` proxying `/api` and `/ws` to `8411`

## 4. Data Flow - Execution

1. UI requests capability operations.
2. User fills inputs and clicks Execute.
3. UI calls plan endpoint.
4. Engine validates inputs, resolves placeholders/wordlists/provider, builds argv plan.
5. UI calls execute endpoint.
6. RunService creates run record (`queued`).
7. Runner spawns subprocess with argv array.
8. Stdout/stderr stream to WS clients and buffers.
9. On exit, parser extracts assets/findings.
10. Normalizer persists findings/assets.
11. Run completes; UI fetches final output.
12. User saves report (or autosave applies).

## 5. Process Boundaries

| Boundary | Rule |
|---|---|
| UI <-> Engine | HTTP/WS only, no direct DB access |
| Engine <-> Tools | argv-only subprocess, no shell |
| Engine <-> Filesystem | confined to `/app/data`, catalog dir, wordlists dir |
| Engine <-> DB | SQLite via repository layer |

## 6. Concurrency Model

- API handled by Tokio async runtime.
- Each run executes in a managed task with timeout/cancellation.
- Output streaming uses broadcast/mpsc channels per run.
- DB writes serialized through repository/service layer; SQLite WAL mode enabled.
- Configurable max concurrent runs.

## 7. Directory Responsibilities

| Path | Responsibility |
|---|---|
| `engine/` | Rust workspace, domain, API, runner, parsers, storage |
| `ui/` | Vite+React+TS frontend |
| `deploy/` | Dockerfile, entrypoint, tool install, healthcheck |
| `assets/brand/` | logos and brand assets |
| `docs/` | plan and project docs |
| `blueprints/` | standalone implementation specs |
| `data/` | runtime persistent data (gitignored) |

## 8. Scalability & Limits

v1 is single-node local operator deployment. It should handle:

- 241 capabilities indexed in memory
- concurrent runs limited by config
- large stdout/stderr with caps
- report/artifact growth on local disk

Future scaling (out of v1 scope): multi-user auth, Postgres, remote workers, distributed queue.