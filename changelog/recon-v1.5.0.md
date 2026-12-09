# recon v1.5.0

Baseline v1.0.0. Target v1.5.0 (foundation + initial recon pipeline migration).

## Summary
Introduces schema 3 execution foundations for recon: script runner, artifact gating, proof capture, post-processors, artifact/proof/resume APIs, and initial schema-3 recon capabilities (`scope-intake`, `attack-surface-graph`, `report`). Fixes selected broken recon command patterns.

## Schema
- Added operation fields: `runner`, `script`, `out_file`, `post`, `post_inputs`, `success_regex`, `failure_regex`, `timeout_class`, `idempotent`, `depth`, `requires_artifacts`, `provides`, `artifact_schema`, `noise`.
- Added capability fields: `schema`, `requires_artifacts`, `provides`.
- Catalog validation: runner/timeout_class/post-processor validation; schema-3 recon ops require `out_file`.

## Engine
- Planner: artifact gate checks (`requires_artifacts`), timeout class resolution, token resolution for script/out_file.
- Runner: script mode (`bash -euo pipefail`) writes `op.sh`; proof evaluation writes `proof.txt`; post-process pipeline; publishes out_file to run dir and artifact root.
- Store/model: run artifacts include `proof_txt`, `script_path`, `out_file`; run result includes `proof_status`, `proof_line`.
- API: added `GET /api/v1/artifacts`, `GET /api/v1/runs/{id}/proof`, `POST /api/v1/runs/{id}/resume`.

## Catalog (recon)
- Upgraded all recon capabilities to schema 3 (operation contract fields added across recon ops).
- Added schema-3 capabilities: `recon.scope-intake`, `recon.live-host-probe`, `recon.waf-cdn-detect`, `recon.content-discovery`, `recon.parameter-discovery`, `recon.api-discovery`, `recon.vhost-discovery`, `recon.screenshot-capture`, `recon.attack-surface-graph`, `recon.report`.
- Fixed `crt.sh` query to use `%25.{domain}`.
- Fixed SPF TXT lookup.
- Fixed `puredns bruteforce` to use wordlist input and write output.
- Deduplicated duplicate recon argv/script operations (including theharvester/whois/mapcidr/waybackurls/osint duplicates).

## Migration
- Existing schema 2 capabilities remain loadable.
- New schema-3 recon operations must declare `out_file`.
- Legacy runs remain readable; proof fields may be empty on old records.

## Acceptance (this foundation pass)
- [x] Schema 3 model loads and validates.
- [x] Script runner executes and stores script evidence.
- [x] Proof endpoint returns proof status/text.
- [x] Artifact gate blocks missing required artifacts.
- [x] Initial schema-3 recon entry/exit capabilities added.
- [ ] Full 26-cap recon rewrite completed (next pass).
- [ ] Full lab smoke matrix completed (next pass).
