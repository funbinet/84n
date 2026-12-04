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

## Default Paths (Container)

| Path | Purpose |
|:---|:---|
| `/app/data/db/84n.db` | SQLite database |
| `/app/data/reports` | Saved report files |
| `/app/data/artifacts` | Run artifacts |
| `/app/data/exports` | Export outputs |
| `/app/data/logs` | Runtime logs |

Host mount default: `./data:/app/data`.

## Run Record

Stored run data includes:

- run id, capability, operation, provider
- command preview
- inputs (JSON)
- status, exit code, duration
- stdout/stderr
- parse stats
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
- Unpacked at startup to `E84N_WORDLISTS_DIR` (default `/app/wordlists`) when empty.
- Extracted wordlist text files are gitignored.
