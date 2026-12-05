<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 08 - Data, Storage, and Reports

## Storage Model

84N uses SQLite for indexed state and filesystem for report/output artifacts.

| Store | Purpose |
|:---|:---|
| SQLite | Runs, settings, credentials metadata/values, report index |
| Filesystem | Report content, artifacts, exports, logs |

## Default Paths (Host Mode)

| Path | Purpose |
|:---|:---|
| `./data/db/84n.db` | SQLite database |
| `./data/reports` | Saved report files/indexed outputs |
| `./data/runs/<run_id>/` | Per-run raw/processed artifacts + manifest |
| `./data/artifacts` | Execution artifacts |
| `./data/wordlists` | Unpacked wordlists |

## Run Record

Stored run data includes:

- run id, capability, operation, provider
- command preview + inputs (JSON)
- status, stage, failure reason, exit code, duration
- stdout/stderr
- parsed findings/assets + parse stats
- artifact paths (raw/manifest/processed)
- timestamps

## Reports

Reports are saved from runs and indexed in SQLite.

- Report content is stored on filesystem (JSON content endpoint currently reads/writes `report.json` in report dir).
- UI supports list, preview, edit, save.
- Export endpoint supports JSON/CSV/MD/TXT.

## Credentials

- Stored in SQLite `credentials` table.
- API returns metadata for listing; values are used internally for run environment injection.
- Values should be treated as sensitive local secrets.

## Wordlists

- Bundled zip: `deploy/wordlists.zip`
- Unpacked at startup to `E84N_WORDLISTS_DIR` (default `./data/wordlists`) when empty.
- Extracted wordlist text files are gitignored.
