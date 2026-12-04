<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 04 - Tech Stack

## 1. Stack Summary

| Layer | Technology | Version/Note |
|---|---|---|
| Language (engine) | Rust | stable, 2021 edition+ |
| Async runtime | Tokio | multi-thread runtime |
| Web framework | Axum | REST + WS |
| Serialization | Serde, serde_json | JSON/TOML handling |
| Catalog format | TOML | capability catalog source |
| Database | SQLite | WAL mode, local persistence |
| DB access | SQLx or rusqlite | migrations + typed queries |
| Logging | tracing + tracing-subscriber | structured logs |
| UI build | Vite | fast dev/build |
| UI framework | React | component model |
| UI language | TypeScript | typed UI contracts |
| UI styling | CSS variables + tokenized styles | strict palette enforcement |
| Packaging | Docker, Docker Compose | Linux portability |
| Platform | Linux | Docker-capable hosts only |

## 2. Why This Stack

### Rust Engine
- Memory-safe, fast process orchestration.
- Excellent for subprocess control, parsing, concurrency.
- Low idle resource footprint.

### Axum
- Lightweight, Tokio-native, clean routing and WS support.

### Vite + React + TypeScript
- Vite provides fast builds and dev server.
- React provides flexible component ecosystem and predictable UI composition.
- TypeScript enforces API/UI contract safety.

### SQLite
- Zero external DB dependency.
- Portable, simple backups, good for local operator data.

### Docker
- Reproducible environment for engine, UI, and security tools.
- Simple Linux deployment.

## 3. Out-of-Scope Technologies for v1

- Heavy desktop GUI runtimes
- Electron-based desktop shell
- Node.js backend runtime
- Cloud-dependent mandatory services
- Non-Linux deployment targets

## 4. Dependency Policy

- Prefer mature, widely used crates/packages.
- Pin major versions.
- Minimize dependency count.
- Audit dependencies for security.
- Avoid UI libraries that impose non-palette styling difficult to override.

## 5. Build Outputs

| Output | Description |
|---|---|
| `84n-engine` | Rust binary serving API, WS, static UI |
| `ui/dist` | Vite production build assets |
| `84n:local` | Docker image containing runtime + tools + UI |