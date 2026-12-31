<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 12 - Showcase

## Purpose

This document is a template for presenting 84N in demos, fairs, sponsor decks, and technical walkthroughs.

## One-Line Description

84N is a Linux-first host-run security operations platform with a Rust engine and a Vite + React operator console.

## Demo Flow

| Step | What to show |
|:---|:---|
| 1 | Start with `./scripts/run.sh` and open `http://0.0.0.0:8411` |
| 2 | Dashboard: phases, runs, provider availability |
| 3 | Capability Workspace: select operation, validate inputs, execute, stream logs |
| 4 | Output: raw/findings/assets/JSON and export |
| 5 | Providers: probe/install and API key storage |
| 6 | Reports: saved report preview/edit/save |

## Key Talking Points

- Catalog-driven capability model (11 phases, 241 capabilities).
- Argv-only execution (no shell interpolation).
- Real-time run streaming.
- Provider status and credential management.
- Local host-tools Linux runtime.

## v2.0.0+ Addendum
See `blueprints/00-overview.md` and `blueprints/13-24` for the authoritative target architecture (multi-tenant dossier graph, orchestrator, egress/C2/AI, deployment, CI/DR). This file remains v1.5.0 baseline evidence.
