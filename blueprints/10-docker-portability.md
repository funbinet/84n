<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 10 - Docker and Portability

## Deployment Model

84N is Docker-first for Linux hosts.

```bash
docker compose up --build -d
```

## Container

| Item | Value |
|:---|:---|
| Base image | Arch Linux |
| Exposed port | `8411` |
| Healthcheck | `GET /healthz` |
| Entrypoint | `84n-entrypoint` |
| Command | `84n-engine` |

## Build Stages

1. UI build stage (Node) builds Vite app.
2. Engine build stage (Rust) builds `e84n-api`.
3. Runtime stage (Arch) installs runtime packages, copies engine/UI/catalog/assets, configures entrypoint.

## Runtime Directories

| Path | Purpose |
|:---|:---|
| `/app/data` | Persistent state (mounted volume) |
| `/app/catalog` | Capability catalog |
| `/app/ui/dist` | Built UI assets |
| `/app/wordlists` | Wordlists (unpacked from bundled zip) |

## Wordlists

- `deploy/wordlists.zip` is copied into the image.
- Entrypoint unpacks it into `E84N_WORDLISTS_DIR` when empty.
- This keeps required `{wl:...}` paths available at runtime.

## Portability Notes

- Target platform is Linux with Docker.
- Tool availability depends on installed binaries and provider mappings.
- Arch base supports pacman-based installs; some tools require release binaries or additional manifests.
- For offline/restricted environments, prebuilt images and preinstalled tools are recommended.
