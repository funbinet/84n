<p align="center">
  <img src="docs/84n-white.png" alt="84N" width="360" />
</p>

<h1 align="center">84N</h1>

<p align="center">
  A fast, portable, resource-efficient offensive security operations framework for Linux.
</p>

<p align="center">
  <strong>Rust Engine · Vite + React UI · Docker-first</strong>
</p>

---

## Overview

**84N** is a Linux-based security operations platform built for speed, portability, and operational clarity. It combines a high-performance Rust execution engine with a lightweight Vite + React web interface, packaged for Docker-first deployment.

84N provides a structured capability model across 11 phases, operation-level execution, live output streaming, parsed findings/assets, report persistence, and a strict operator-focused design system.

## Quick Start

```bash
git clone https://github.com/funbinet/84n.git
cd 84n
docker compose up --build -d
```

Open:

- **UI:** http://localhost:8411
- **Data:** `./data`
- **Logs:** `docker compose logs -f 84n`
- **Stop:** `docker compose down`

## Core Capabilities

- **11 operational phases** covering recon through CTF workflows
- **241 capabilities** with operation-level command planning and execution
- **Argv-only execution** - no shell interpolation
- **Live execution logs** over WebSocket
- **Structured output** - raw, findings, assets, parse stats
- **Report persistence** - save/export raw, findings, assets, or full bundles
- **Provider awareness** - tool availability, version, and diagnostics
- **Dark/light modes** - default dark, toggle near settings

## Design System

84N uses a strict palette:

| Token | Hex | Role |
|---|---|---|
| Accent | `#F2780C` | Primary action/focus/active state |
| Light | `#F2F1F2` | Light surfaces / dark-mode foreground |
| Muted Light | `#A6A6A6` | Muted text/borders in dark mode |
| Muted Dark | `#595959` | Muted text/borders in light mode |
| Dark | `#0D0D0D` | Dark surfaces / light-mode foreground |
| Positive | `#00FF00` | Success/positive feedback only |
| Negative | `#FF0000` | Error/negative feedback only |

No other colors. No shades.

## Technology

| Layer | Technology |
|---|---|
| Engine | Rust, Tokio |
| API | Axum REST + WebSocket |
| UI | Vite, React, TypeScript |
| Storage | SQLite + filesystem artifacts |
| Packaging | Docker, Docker Compose |
| Platform | Linux (Docker-capable systems) |

## Documentation

- [84N Plan](docs/84n-plan.md)
- [Blueprints](blueprints/00-overview.md)

## Blueprints

The `blueprints/` directory contains standalone, implementation-grade 84N specifications. They are written so an engineering team or AI agent can build 84N from them independently.

## Legal

84N is intended for authorized security testing, research, lab, and educational use on Linux systems. Obtain explicit authorization before testing any target. Users are responsible for lawful use.