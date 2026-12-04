<p align="center">
  <img src="assets/brand/84n-white.png" alt="84N" width="360" />
</p>

<h1 align="center">84N</h1>

<p align="center">
  <strong>84N</strong> is a fast, Linux-first security operations platform built with a Rust engine, a Vite + React interface, and a Docker-first runtime.
</p>

<p align="center">
  <img alt="Platform" src="https://img.shields.io/badge/Platform-Linux-F2780C?style=for-the-badge&labelColor=0D0D0D" />
  <img alt="Engine" src="https://img.shields.io/badge/Engine-Rust-F2780C?style=for-the-badge&labelColor=0D0D0D" />
  <img alt="UI" src="https://img.shields.io/badge/UI-Vite%20%2B%20React-F2780C?style=for-the-badge&labelColor=0D0D0D" />
  <img alt="Runtime" src="https://img.shields.io/badge/Runtime-Docker-F2780C?style=for-the-badge&labelColor=0D0D0D" />
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> ·
  <a href="#what-84n-does">What 84N Does</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#providers-and-credentials">Providers and Credentials</a> ·
  <a href="#documentation">Documentation</a>
</p>

---

## What 84N Does

84N is an operator console for catalog-driven security workflows on Linux. It turns a large capability catalog into a structured web interface with live execution, parsed output, provider status, API key management, and report storage.

| Area | Current State |
|:---|:---|
| Platform | Linux (Docker-capable host) |
| Runtime | Arch Linux container, Docker Compose |
| Engine | Rust + Axum + Tokio |
| UI | Vite + React + TypeScript |
| Catalog | 11 phases, 241 capabilities, operation-level execution |
| Provider Model | Binary providers resolved from catalog operations |
| Credentials | Provider API keys stored locally and injected into runs |
| Wordlists | Bundled archive unpacked on startup to the configured wordlists directory |
| Reports | Stored run reports with preview/edit/save workflow |

## Quick Start

```bash
git clone https://github.com/funbinet/84n.git
cd 84n
docker compose up --build -d
```

Open the UI:

```text
http://localhost:8411
```

Useful commands:

```bash
docker compose logs -f 84n
docker compose down
docker compose up --build -d
```

## Core Features

| Feature | Description |
|:---|:---|
| Catalog-driven operations | Capabilities and operations are defined in `engine/catalog/capabilities.toml` and loaded by the Rust engine. |
| Live execution | Runs stream stdout/stderr/status over WebSocket to the UI. |
| Structured output | Each run keeps raw output, parsed findings, parsed assets, and parse stats. |
| Provider status | Providers are probed from the host/container PATH and surfaced with install/status/path details. |
| Per-phase availability | Phase availability is computed from required binaries in the catalog. |
| API key management | Credentials can be saved per provider and are injected as environment variables during execution. |
| Reports | Runs can be exported/saved and reviewed in the Reports screen. |
| Docker-first deployment | Single container serves the API and built UI on port `8411`. |

## Architecture

```text
Browser (React UI)
  -> REST /api/v1
  -> WS   /api/v1/ws/runs/{id}

84N Engine (Rust)
  -> Catalog loader / planner
  -> Provider resolver / installer
  -> Runner (argv-only subprocess)
  -> Parser + normalizer
  -> SQLite + filesystem reports

Container Runtime (Arch Linux)
  -> Security tools / system binaries
  -> Wordlists (/app/wordlists)
  -> Persistent data (/app/data)
```

## Screens

| Screen | Purpose |
|:---|:---|
| Dashboard | System overview, phase usage, capability counts, provider availability, recent runs. |
| Capability Workspace | Select operation, enter inputs, execute, view execution log and output (raw/findings/assets/json), export. |
| Logs | Run history and run details (inputs, stdout, findings, assets). |
| Providers | Provider list, install actions, API keys/credentials, per-phase provider availability. |
| Reports | Saved report list with preview/edit/save flow. |

## Providers and Credentials

84N resolves providers by binary name from catalog operations.

- **Provider probe:** detects installed binaries and paths.
- **Provider install:** best-effort install via package manager mappings, known release binaries, or fallback methods (coverage depends on tool).
- **Credentials/API keys:** stored in local storage and injected as environment variables for matching provider runs.

Example credential environment mapping:

| Provider | Environment Variable |
|:---|:---|
| `github` | `GITHUB_TOKEN` / `GITHUB_API_KEY` |
| `shodan` | `SHODAN_API_KEY` |
| `censys` | `CENSYS_API_ID`, `CENSYS_API_SECRET` |

The UI also supports custom provider/key names for other API-key tools.

## Wordlists

The catalog references wordlists using `{wl:...}` tokens. 84N ships a bundled `deploy/wordlists.zip` and unpacks it on startup when the wordlists directory is empty.

- Default wordlists directory: `/app/wordlists`
- Runtime override: `E84N_WORDLISTS_DIR`
- Extracted wordlists are ignored by git; the zip is the shipped artifact.

## Data and Persistence

| Path | Purpose |
|:---|:---|
| `./data/db` | SQLite database (runs, reports index, settings, credentials) |
| `./data/reports` | Saved report artifacts |
| `./data/artifacts` | Execution artifacts |
| `./data/logs` | Runtime logs |
| `./data/exports` | Exported files |

## Development

### UI

```bash
cd ui
npm ci
npm run build
```

### Engine

```bash
cd engine
cargo check -p e84n-api
```

### Docker

```bash
docker compose up --build -d
docker compose logs -f 84n
```

## Documentation

| Document | Description |
|:---|:---|
| [Blueprints](blueprints/00-overview.md) | Implementation blueprints for 84N |
| [Plan](docs/84n-plan.md) | Project plan and scope notes |
| [Docs Index](docs/README.md) | Documentation entry point |

## Security and Legal

84N is intended for authorized security testing, research, lab, and defensive validation workflows. Only use it against systems and data you are explicitly authorized to assess.

## License

See [LICENSE](LICENSE).
