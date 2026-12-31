<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 06 - Execution Engine

## Responsibilities

| Component | Responsibility |
|:---|:---|
| Catalog | Load/normalize capabilities and operations. |
| Dispatch/Planner | Validate inputs and build execution plan (argv). |
| Runner | Spawn subprocess, capture stdout/stderr, enforce timeout. |
| Parser/Normalizer | Convert raw output into findings/assets/stats. |
| Jobs | Track run lifecycle and stream events. |
| Providers | Probe/install/resolve provider binaries. |

## Execution Flow

1. Receive run/plan request.
2. Resolve capability + selected sub-action operation.
3. Validate required inputs (capability + operation-level overrides).
4. Resolve placeholders (`{input}`, `{artifacts}`, `{wl:...}`) and script paths.
5. Resolve binary/script (including alias mapping where needed).
6. Spawn process with argv (no shell command string).
7. Stream real events: `stage/status/stdout/stderr/parsed/completed`.
8. Persist raw stdout/stderr, manifest, processed output, and final run record.

## Run Artifacts

Per run: `raw/stdout.txt`, `raw/stderr.txt`, `manifest.json`, `output/processed.txt`, `output/processed.json`.

Raw evidence is preserved. Processed output is generated separately (summary/findings/assets/meaningful extracted lines, no full raw stdout dump) and can be edited from run detail.

## Safety Rules

- No shell command-string execution.
- Argv array only.
- Input requiredness enforced before run.
- Output capped to protect UI/storage.
- Provider missing returns explicit error/status.

## Provider Resolution

- Provider availability is detected via PATH lookup (`which`).
- Alias resolution maps catalog names to installed names when needed (example: `httpx-pd` -> `httpx`).
- Install endpoint attempts:
  1. pacman mapping / pacman package name
  2. known release binary install
  3. fallback methods (where configured)

## Run Statuses / Stages

| Status | Meaning |
|:---|:---|
| `queued` | Run accepted |
| `running` | Process active |
| `ok` | Exit code 0 |
| `findings-present` | Exit code 1 with meaningful findings/output |
| `usage` | Bad args/usage exit |
| `timeout` | Process exceeded timeout |
| `provider-error` | Missing provider/spawn/runtime error |
| `failed` | General failure |

Stages: `prepare`, `execute`, `capture`, `harvest`, `complete/failed`.

## Known Limits

- Provider install coverage is not complete for all 403 catalog binaries.
- Wordlist-dependent operations require the referenced wordlist files to exist.
- Some tools require API keys/credentials or specific runtime environment.

## v2.0.0+ Addendum
See `blueprints/00-overview.md` and `blueprints/13-24` for the authoritative target architecture (multi-tenant dossier graph, orchestrator, egress/C2/AI, deployment, CI/DR). This file remains v1.5.0 baseline evidence.
