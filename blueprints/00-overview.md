<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 00 - Overview

## What 84N Is

**84N** is a Linux-first security operations platform. It combines a Rust execution engine, a Vite + React operator interface, and a Local-first Linux runtime to run catalog-driven security capabilities with live output, provider awareness, and report persistence.

## Design Goals

| Goal | Meaning |
|:---|:---|
| Fast | Low-overhead UI and engine, direct run streaming, minimal runtime layers. |
| Portable | Local-first deployment on Linux hosts. |
| Operational | Clear capability selection, input validation, execution logs, and structured outputs. |
| Reliable | Argv-only execution, explicit provider resolution, persistent run/report storage. |
| Consistent | Strict 84N design system and predictable screen structure. |

## Operational Model

| Layer | Description |
|:---|:---|
| Phases | 11 workflow domains (recon to CTF). |
| Capabilities | 241 catalog-defined actions grouped by phase. |
| Operations | Concrete provider commands/options for a capability. |
| Runs | Planned and executed operations with logs, outputs, findings, and assets. |
| Reports | Saved run bundles available for preview/export/edit flow. |

## Current Runtime

| Item | Value |
|:---|:---|
| Platform | Linux host (Arch/Debian supported) |
| Runtime mode | Host tools (no container runtime) |
| UI/Engine port | `8411` |
| UI | Vite + React + TypeScript |
| Engine | Rust + Axum + Tokio |
| Storage | SQLite + filesystem artifacts/reports |
| Wordlists | Bundled zip unpacked on startup |

## Quick Start

```bash
git clone https://github.com/funbinet/84n.git
cd 84n
./scripts/run.sh
```

Open `http://127.0.0.1:8411` (or your configured bind).

## Blueprint Index

| File | Purpose |
|:---|:---|
| [00-overview.md](00-overview.md) | Product overview and index |
| [01-identity-brand.md](01-identity-brand.md) | Brand, naming, logos, voice |
| [02-design-system.md](02-design-system.md) | Visual system and UI rules |
| [03-architecture.md](03-architecture.md) | System architecture and data flow |
| [04-tech-stack.md](04-tech-stack.md) | Technology choices |
| [05-catalog-model.md](05-catalog-model.md) | Catalog schema and capability model |
| [06-execution-engine.md](06-execution-engine.md) | Planning, execution, parsing, provider handling |
| [07-api-realtime.md](07-api-realtime.md) | REST/WS API contracts |
| [08-data-storage-reports.md](08-data-storage-reports.md) | Storage, reports, exports |
| [09-frontend.md](09-frontend.md) | UI structure and behavior |
| [10-docker-portability.md](10-docker-portability.md) | Local runtime/wordlists |
| [11-security-testing-release.md](11-security-testing-release.md) | Security, testing, release checks |
| [12-showcase.md](12-showcase.md) | Showcase template |

## v1 Acceptance Criteria

| Criteria | Status Target |
|:---|:---|
| Local host startup on Linux | Required |
| UI available on port 8411 | Required |
| Catalog loads 11 phases / 241 capabilities | Required |
| Runs execute with live logs | Required |
| Raw/findings/assets visible | Required |
| Reports persist in mounted data volume | Required |
| Providers/credentials manageable in UI | Required |
| Theme/font/settings functional | Required |
| No em dashes in product/docs | Required |
