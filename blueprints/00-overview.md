<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 00 - Overview

## What is 84N

**84N** is a fast, portable, resource-efficient offensive security operations framework for Linux. It provides a structured operator interface for running security capabilities across 11 phases, with live execution feedback, parsed findings/assets, and persistent reporting.

84N is built as:

- **Rust engine** for planning, execution, parsing, normalization, and persistence.
- **Vite + React + TypeScript UI** for a lightweight, fast operator experience.
- **Docker-first deployment** for reproducible Linux operation.

## Design Goals

| Goal | Meaning |
|---|---|
| Fast | Low startup overhead, responsive UI, live execution streaming |
| Portable | Clone, build, run with Docker on Linux |
| Efficient | Lower resource usage than heavy desktop runtimes |
| Reliable | Argv-only execution, typed parsing, persistent storage |
| Clear | Raw output, findings, assets, status, and errors are visible |
| Consistent | Strict design system and predictable workflows |

## Operational Model

84N organizes work into:

1. **Phases** - 11 high-level operational domains.
2. **Capabilities** - 241 discrete actions grouped by phase.
3. **Operations** - sub-actions within a capability, each with a command/provider template.
4. **Runs** - planned and executed operations with logs, outputs, and parsed results.
5. **Reports** - saved bundles of raw output, findings, assets, and metadata.

## Default Runtime

```bash
git clone https://github.com/funbinet/84n.git
cd 84n
docker compose up --build -d
```

- UI: `http://localhost:8411`
- Data: `./data`
- Logs: `docker compose logs -f 84n`
- Stop: `docker compose down`

## Platform Scope

84N targets **Linux systems capable of running Docker**. The default deployment assumes a trusted Linux operator host. Non-Linux platform packaging is out of scope for v1.

## Blueprint Index

| File | Purpose |
|---|---|
| [00-overview.md](00-overview.md) | Product overview and blueprint index |
| [01-identity-brand.md](01-identity-brand.md) | Brand, logos, naming, voice |
| [02-design-system.md](02-design-system.md) | Colors, themes, layout, components, accessibility |
| [03-architecture.md](03-architecture.md) | System architecture and runtime topology |
| [04-tech-stack.md](04-tech-stack.md) | Technology choices and rationale |
| [05-catalog-model.md](05-catalog-model.md) | Phase/capability/operation catalog schema |
| [06-execution-engine.md](06-execution-engine.md) | Planning, execution, parsing, jobs, realtime |
| [07-api-realtime.md](07-api-realtime.md) | REST/WS contracts, errors, auth |
| [08-data-storage-reports.md](08-data-storage-reports.md) | SQLite, artifacts, reports, exports |
| [09-frontend.md](09-frontend.md) | UI screens, flows, state, interactions |
| [10-docker-portability.md](10-docker-portability.md) | Docker, tools, volumes, Linux portability |
| [11-security-testing-release.md](11-security-testing-release.md) | Security, QA, performance, release |
| [12-showcase.md](12-showcase.md) | Showcase/fair/sponsor document template (post-v1) |

## v1 Acceptance Criteria

- [ ] Docker-first startup works on Linux.
- [ ] UI available at `http://localhost:8411`.
- [ ] 11 phases and 241 capabilities loaded.
- [ ] Operation dry-run and execution work.
- [ ] Live logs stream in UI.
- [ ] Raw/findings/assets render correctly.
- [ ] Reports save and persist in `./data`.
- [ ] Dark/light theme toggle works; dark default.
- [ ] Only approved palette + red/green feedback used.
- [ ] Supported tools run in default container.