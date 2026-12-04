<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 08 - Data, Storage & Reports

## 1. Storage Model

84N uses:

- **SQLite** for structured metadata: settings, runs, findings, assets, reports, audit.
- **Filesystem** for large artifacts: raw stdout/stderr, exports, report bundles.

All persistent data lives under `/app/data` (Docker volume).

## 2. Data Layout

```text
/app/data/
  db/84n.db
  reports/
  artifacts/
  logs/
  exports/
  tmp/
```

## 3. SQLite Tables (Minimum)

- `settings(key, value_json, updated_at)`
- `runs(id, capability_id, operation_index, operation_name, provider, command_preview, argv_json, inputs_json, status, exit_code, stdout_path, stderr_path, duration_ms, parse_stats_json, started_at, finished_at, error)`
- `assets(id, run_id, kind, key, attrs_json, first_seen, last_seen)`
- `findings(id, run_id, capability_id, title, detail, severity, confidence, mitre_json, dedupe_key, first_seen, last_seen)`
- `reports(id, run_id, capability_id, operation_name, phase, status, base_name, dir_path, formats_json, autosaved, created_at)`
- `artifacts(id, run_id, kind, path, sha256, bytes, media_type, created_at)`
- `audit_log(id, ts, actor, action, detail_json)`

## 4. Report Bundle

A saved report creates:

```text
/app/data/reports/<yyyy>/<mm>/<dd>/<report_id>/
  meta.json
  raw.stdout.txt
  raw.stderr.txt
  parsed.findings.json
  parsed.assets.json
  report.json
  report.txt
  report.csv
  report.html
```

Formats depend on save scope and selected exports.

## 5. Save Scopes

| Scope | Includes |
|---|---|
| Raw | command metadata, stdout, stderr |
| Findings | parsed findings export |
| Assets | parsed assets export |
| All | raw + findings + assets + metadata + selected exports |

## 6. Autosave

- Setting: `autosave_reports` (default false).
- When enabled, autosave creditable runs (`ok`, `findings-present`).
- Failures are not autosaved unless explicitly configured in future; v1 default is no.

## 7. Retention & Backup

- Data persists across container restarts via `./data` mount.
- Backup = stop writes or stop container and copy `./data`.
- Restore = replace `./data` contents before start.
- Provide export/import utilities in later phase.