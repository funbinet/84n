<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 10 - Local Runtime and Portability

## Deployment Model

84N runs locally as a web app on Linux (host tools mode).

```bash
./scripts/run-local.sh
```

## Runtime

| Item | Value |
|:---|:---|
| Mode | Host tools |
| Bind | `127.0.0.1:8411` (default) |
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

- Docker/Arch container runtime is removed from the default project path.
- Sudo is optional and only used when enabled in settings for install commands that require privileges.
