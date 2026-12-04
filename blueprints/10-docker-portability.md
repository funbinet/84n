<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 10 - Docker & Portability

## 1. Platform

84N v1 targets **Linux hosts with Docker and Docker Compose**.

## 2. Default Commands

```bash
docker compose up --build -d
# UI: http://localhost:8411
docker compose logs -f 84n
docker compose down
```

## 3. Compose Contract

- Service/container: `84n`
- Port: `8411:8411`
- Volume: `./data:/app/data`
- No profiles
- Default full tool access: `privileged: true`, `seccomp=unconfined`, `apparmor=unconfined`, required caps/devices
- Restart: `unless-stopped`
- Healthcheck: `/healthz`

## 4. Image Build

Multi-stage:
1. Node/Vite build UI
2. Rust build engine
3. Debian-based runtime with security tools + engine + UI dist

## 5. Tooling

Runtime image includes supported security tools and dependencies. A tool manifest defines required binaries, install method, and version checks. Provider probe reports availability in UI.

## 6. Persistence

`/app/data` contains DB, reports, artifacts, logs, exports. Data survives `docker compose down`.

## 7. Security Note

Default container is privileged for tool compatibility. Run on trusted Linux host; do not expose publicly without authentication and network controls.