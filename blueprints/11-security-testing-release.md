<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 11 - Security, Testing & Release

## 1. Security

- Argv-only execution, no shell.
- Input validation and placeholder resolution.
- Wordlist/path sandboxing under allowed dirs.
- Optional bearer token (`E84N_AUTH_TOKEN`).
- Audit log for plans/runs/saves/deletes.
- Privileged container warning in docs.

## 2. Testing

### Rust
- Unit tests: catalog, planner, runner status mapping, parsers, normalizer.
- Integration: plan/execute mock binaries, SQLite persistence, report save.

### API
- Contract tests for all v1 endpoints.
- WS event tests.

### UI
- Component tests for workspace/log/output/save.
- E2E smoke: execute, view raw/findings/assets, save report, theme toggle.

### Docker
- Clean build/run smoke.
- Healthcheck, UI 8411, persistence across restart.

## 3. Performance Targets

- Fast startup on warm Docker cache.
- Low idle CPU/RAM relative to desktop GUI stacks.
- Live log latency acceptable for operator use.
- Large output capped and virtualized in UI.

## 4. Release

- Semver: `v1.0.0` etc.
- Changelog.
- Tagged Docker images.
- First public working commit after v1 functional; no push without explicit request.