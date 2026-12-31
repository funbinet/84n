> **Update (current):** 84N now runs in host-tools mode (no Docker runtime). This document is retained as historical packaging reference; use `scripts/run.sh` and host tool/provider setup.

<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 10 - Local Runtime and Portability

## Deployment Model

84N runs locally as a web app on Linux (host tools mode).

```bash
./scripts/run.sh
```

## Runtime

| Item | Value |
|:---|:---|
| Mode | Host tools |
| Bind | `0.0.0.0:8411` (default) |
| Engine | Native Rust binary (`e84n-api`) |
| UI | Built Vite assets served by engine |
| Tool source | Host PATH / host package manager |

## OS Support (Install Helpers)

| OS | Package Manager |
|:---|:---|
| Arch Linux | `pacman` |
| Debian/Ubuntu | `apt-get` |

## Data/Wordlists

| Path | Purpose |
|:---|:---|
| `./data` | Local data root |
| `./data/wordlists` | Wordlists (auto-unpacked from `deploy/wordlists.zip`) |
| `./data/reports` | Reports |
| `./data/db` | SQLite DB |

## Notes

- No Docker runtime is included.
- Sudo is optional and only used when enabled in settings for install commands that require privileges.

## v2.0.0+ Addendum
See `blueprints/00-overview.md` and `blueprints/13-24` for the authoritative target architecture (multi-tenant dossier graph, orchestrator, egress/C2/AI, deployment, CI/DR). This file remains v1.5.0 baseline evidence.
