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
| Packaging | Docker + Docker Compose | Reproducible Linux deployment |
| Container base | Arch Linux | Rolling Linux runtime for tooling ecosystem |

## Rationale

| Choice | Reason |
|:---|:---|
| Rust engine | Strong control over process execution and low overhead. |
| Axum/Tokio | Simple async HTTP/WS service with good performance. |
| Vite/React | Fast build/dev loop and lightweight UI runtime. |
| Docker-first | Consistent startup on Linux hosts. |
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
docker compose up --build -d

# engine check
cd engine && cargo check -p e84n-api

# ui build
cd ui && npm run build
```
