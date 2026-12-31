<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 04 - Tech Stack

## Stack

| Layer | Technology | Purpose |
|:---|:---|:---|
| Engine | Rust | Core domain logic, performance, safety |
| Async runtime | Tokio | Process execution, API concurrency |
| API | Axum | REST + WebSocket endpoints |
| Storage | SQLite (rusqlite) | Local persistent state |
| UI | React + TypeScript + Vite | Fast operator interface |
| Styling | CSS (custom) | Strict design system implementation |
| Packaging | Local run script (`run.sh`) | Simple local Linux deployment |
| Container base | Linux | Rolling Linux runtime for tooling ecosystem |

## Rationale

| Choice | Reason |
|:---|:---|
| Rust engine | Strong control over process execution and low overhead. |
| Axum/Tokio | Simple async HTTP/WS service with good performance. |
| Vite/React | Fast build/dev loop and lightweight UI runtime. |
| Local-first | Consistent startup on Linux hosts. |
| Arch base | Linux-native package ecosystem and flexible tool installation. |

## Dependencies (High Level)

### Engine
- `axum`, `tokio`, `tower-http`
- `serde`, `serde_json`, `toml`
- `rusqlite`
- `uuid`, `chrono`, `which`

### UI
- `react`, `react-dom`
- `vite`, `typescript`

## Runtime Commands

```bash
# full stack
./scripts/run.sh

# engine check
cd engine && cargo check -p e84n-api

# ui build
cd ui && npm run build
```

## v2.0.0+ Addendum
See `blueprints/00-overview.md` and `blueprints/13-24` for the authoritative target architecture (multi-tenant dossier graph, orchestrator, egress/C2/AI, deployment, CI/DR). This file remains v1.5.0 baseline evidence.
