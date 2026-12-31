<p align="center">
  <img src="assets/brand/84n-white.png" alt="84N" width="360" />
</p>

<h1 align="center">84N</h1>

<p align="center">
  <strong>84N</strong> is a Linux-first security operations platform built with a Rust engine and a Vite + React interface. It runs locally as a web app and uses host-installed tools.
</p>

<p align="center">
  <img alt="Platform" src="https://img.shields.io/badge/Platform-Linux-F2780C?style=for-the-badge&labelColor=0D0D0D" />
  <img alt="Engine" src="https://img.shields.io/badge/Engine-Rust-F2780C?style=for-the-badge&labelColor=0D0D0D" />
  <img alt="UI" src="https://img.shields.io/badge/UI-Vite%20%2B%20React-F2780C?style=for-the-badge&labelColor=0D0D0D" />
  <img alt="Mode" src="https://img.shields.io/badge/Mode-Host%20Tools-F2780C?style=for-the-badge&labelColor=0D0D0D" />
</p>

---

## What 84N Does

84N is a local operator console for script-orchestrated security workflows on Linux. It loads phase manifests from per-phase Python scripts (`scripts/phases/*/*.py`), plans/runs selected actions with the Rust engine, streams real run events/logs, stores run artifacts, and manages provider/API key setup.

| Area | Current State |
|:---|:---|
| Platform | Linux (Arch + Debian/Ubuntu supported for host install helpers) |
| Runtime | Local web app (`0.0.0.0:8411` by default) |
| Engine | Rust + Axum + Tokio |
| UI | Vite + React + TypeScript |
| Orchestration | 11 phase scripts, manifest-driven capabilities/actions |
| Execution model | Per-action/sub-action runs (selected operation only) |
| Tools | Host-installed tools (resolved from PATH) + bundled helper scripts |
| Credentials | Provider API keys stored locally and injected into runs |
| Wordlists | Bundled `deploy/wordlists.zip` unpacked to local data dir on startup |

## Quick Start (Local)

```bash
git clone https://github.com/funbinet/84n.git
cd 84n
./scripts/run.sh
```

Open:

```text
http://0.0.0.0:8411
```

## Manual Run

```bash
cd ui && npm ci && npm run build && cd ..
cd engine && cargo build --release -p e84n-api && cd ..
E84N_DATA_DIR=./data E84N_BIND=0.0.0.0:8411 ./engine/target/release/e84n-api
```

## Host Tool Mode

- 84N executes tools from the host PATH.
- The Providers screen shows detected OS/package manager and provider status.
- Install actions use host package managers (Arch: `pacman`, Debian/Ubuntu: `apt-get`).
- Sudo is optional: enable in the header settings dropdown and set a sudo password only when required.
- No container runtime is used.
- No Oniux/Tor transport layer is bundled.

## Run Artifacts and Reports

Each run stores durable artifacts under `./data/runs/<run_id>/`:
- `raw/stdout.txt` and `raw/stderr.txt` (raw evidence, preserved)
- `output/processed.txt` and `output/processed.json` (generated/harvested output)
- `manifest.json` (run metadata)

The UI shows per-action execution checkpoints, live stage progression, live output, capability run history, and a dedicated run detail screen (processed vs raw output). Processed output is derived (summary/findings/assets/meaningful lines) and can be edited/saved; raw stdout/stderr remain immutable evidence.

## Data Paths

| Path | Purpose |
|:---|:---|
| `./data/db` | SQLite database |
| `./data/reports` | Saved report indexes/files |
| `./data/runs` | Per-run raw/processed artifacts and manifests |
| `./data/artifacts` | Execution artifacts |
| `./data/wordlists` | Wordlists (auto-unpacked) |

## Security and Legal

84N is intended for authorized security testing, research, lab, and defensive validation workflows. Only use it against systems and data you are explicitly authorized to assess.

## License

See [LICENSE](LICENSE).
