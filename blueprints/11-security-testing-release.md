<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 11 - Security, Testing, and Release

## Security Model

| Area | Rule |
|:---|:---|
| Execution | Argv-only subprocess execution (no shell command strings). |
| Input validation | Required inputs validated before planning/execution. |
| Credentials | Stored locally; injected as environment variables only for runs. |
| Scope | Intended for authorized testing/research/lab use. |
| Filesystem | Runtime data confined to configured app/data directories. |

## Testing Checklist

| Check | Command/Action |
|:---|:---|
| Engine compile | `cd engine && cargo check -p e84n-api` |
| UI build | `cd ui && npm run build` |
| Docker build/run | `docker compose up --build -d` |
| Health | `curl http://localhost:8411/healthz` |
| Provider probe | `POST /api/v1/providers/probe` |
| Run smoke test | Execute known installed capability (e.g. `dig`) |
| UI smoke | Verify dashboard/capability/providers/logs/reports on desktop and mobile widths |

## Release Checklist

- Catalog loads (11 phases / 241 capabilities).
- UI serves on port 8411.
- No em dashes in UI/docs/commit messages.
- No legacy naming references in 84N code/docs.
- Wordlists zip present and unpack verified.
- Provider install/probe/status endpoints functional.
- Credentials saved and used by runs.
- Reports save/preview/export functional.
- README and blueprints match current behavior.
