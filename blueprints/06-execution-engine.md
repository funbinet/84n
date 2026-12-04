<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 06 - Execution Engine

## 1. Execution Principles

- **Argv-only:** subprocesses are executed as `program + argv[]`.
- **No shell:** no `sh -c`, no shell string evaluation.
- **Observable:** every run has status, logs, exit code, duration, and parse stats.
- **Persistent:** runs and outputs are stored in SQLite/filesystem.
- **Safe by default:** validate inputs, resolve wordlists, sandbox paths.

## 2. Run Lifecycle

```text
queued -> planning -> running -> parsing -> completed
                                   \-> failed|timeout|cancelled
```

## 3. Planning

`plan(capability_id, operation_index, inputs)`:

1. Load capability and operation.
2. Validate required inputs and types.
3. Apply defaults.
4. Resolve `{wl:*}` tokens to allowed wordlist paths.
5. Resolve `{input}` placeholders.
6. Resolve `{artifacts}` to run artifact directory.
7. Resolve provider binary path.
8. Build argv and command preview.
9. Return `ExecutionPlan`.

### Planning Errors

- `CAPABILITY_NOT_FOUND`
- `OPERATION_NOT_FOUND`
- `INPUT_VALIDATION`
- `WORDLIST_MISSING`
- `PLACEHOLDER_UNRESOLVED`
- `PROVIDER_MISSING`

## 4. Running

- Spawn via Tokio process API.
- Capture stdout/stderr pipes.
- Stream lines/chunks over WebSocket.
- Write raw buffers to artifact files.
- Enforce timeout.
- Support cancel (graceful then force kill).

## 5. Status Mapping

| Condition | Status |
|---|---|
| exit 0 | `ok` |
| exit 1 | `findings-present` (or parser override) |
| exit 2 | `usage` |
| exit 124 | `timeout` |
| exit 126 | `not-executable` |
| exit 127 | `not-found` |
| exit 130 | `cancelled` |
| other | `provider-error` |

## 6. Parsing & Normalization

- Select parser by operation output/capability parser.
- Parse stdout into `ParseOutcome {assets, findings, artifacts, unparsed_count}`.
- Normalize assets/findings for dedupe and persistence.
- Return parsed data in API output endpoint; UI must not infer by JSON-decoding raw stdout.

## 7. Realtime Events

```json
{"type":"status","run_id":"r1","status":"running"}
{"type":"stdout","run_id":"r1","line":"..."}
{"type":"stderr","run_id":"r1","line":"..."}
{"type":"parsed","run_id":"r1","assets":3,"findings":0,"unparsed":0}
{"type":"completed","run_id":"r1","exit_code":0,"status":"ok"}
```

## 8. Output Contract

Every completed run exposes:

- command preview
- argv (internal/audited)
- exit code
- status
- duration
- stdout
- stderr
- parse stats
- parsed assets
- parsed findings
- artifact/report paths if saved