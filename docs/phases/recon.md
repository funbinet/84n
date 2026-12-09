# Recon Phase (v1.5.0)

## Overview
Recon is being migrated from command-menu execution to an artifact-gated pipeline. v1.5.0 foundation lands schema 3, script-runner execution, proof capture, post-processors, and artifact/proof/resume APIs. Existing recon capabilities remain loadable; new schema-3 recon capabilities are added as the pipeline entry/exit points.

## Workflow
1. `recon.scope-intake` (schema 3): normalize target -> `scope.txt`, compute `wildcard_ips.txt`, publish `resolvers.txt`.
2. Existing recon capabilities run as argv operations (legacy schema 2) and produce run artifacts under `data/runs/<id>/`.
3. `recon.attack-surface-graph` (schema 3): merges available recon outputs into `assets.json`, `graph.json`, `recon-report.md`.
4. `recon.report` (schema 3): renders final report from `assets.json`.

## Schema 3 (engine)
- Operation fields: `runner` (`argv|script`), `script`, `out_file`, `post`, `post_inputs`, `success_regex`, `failure_regex`, `timeout_class`, `idempotent`, `depth`, `requires_artifacts`, `provides`, `artifact_schema`, `noise`.
- Planner: validates required inputs, resolves `{input}`, `{artifacts}`, `{wl:...}`, script tokens; enforces `requires_artifacts`.
- Runner: argv or bash script (`bash -euo pipefail`), captures raw stdout/stderr, writes `op.sh` for script runs, writes `proof.txt`, classifies proof (`proven|checked|empty|failed`), publishes `out_file` to run dir and artifact root.
- Post processors (Rust): `lowercase`, `strip_scheme`, `dedupe`, `drop_wildcard`, `drop_out_of_scope`, `keep_status`, `tag_provenance`, `unfurl`, `jq`(passthrough placeholder), `merge_json`(placeholder), `score`(placeholder), `sort_unique`, `truncate_lines`.

## New Schema 3 Recon Capabilities
### recon.scope-intake
- Inputs: `target` (required)
- Provides: `artifact:scope.txt`, `artifact:wildcard_ips.txt`, `artifact:resolvers.txt`
- Actions:
  - Normalize Scope (script) -> `{artifacts}/scope.txt`
  - Wildcard Baseline (script) -> `{artifacts}/wildcard_ips.txt`
  - Resolver Pool (script) -> `{artifacts}/resolvers.txt`

### recon.attack-surface-graph
- Provides: `artifact:assets.json`, `artifact:graph.json`, `artifact:recon-report.md`
- Action: Build Graph (script) -> `{artifacts}/assets.json`

### recon.report
- Requires: `artifact:assets.json`
- Provides: `artifact:recon-report.md`
- Action: Render Report (script) -> `{artifacts}/recon-report.md`

## Fixed in this pass
- `crt.sh` queries now use `%25.{domain}`.
- SPF lookup corrected to TXT query.
- `puredns bruteforce` uses a real wordlist and writes output file.
- Added artifact/proof/resume API endpoints.

## Known limits (v1.5.0 foundation)
- Legacy schema-2 recon operations are not yet fully rewritten to schema-3 per-action out_file/proof/post contracts.
- JSON merge/score/jq post-processors are placeholders; structured merge is implemented only in graph builder script.
- UI artifact picker/gate panel/proof badges are API-ready but not fully surfaced.
- Smoke script is a local structural smoke (not a full network lab harness).
