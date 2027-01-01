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

## Acceptance (v1.5.0)
- [x] Schema 3 model loads and validates.
- [x] Script runner executes and stores script evidence (`op.sh`), plan manifest (`plan.json`), proof (`proof.txt`) with stdout/argv hashes.
- [x] Proof endpoint returns proof status/text; resume endpoint exists; non-idempotent runs skip on existing out_file marker.
- [x] Artifact gate blocks missing required artifacts with named error.
- [x] Recon capabilities upgraded to schema 3 contracts (out_file/runner/timeout/post/success fields present; no duplicate recon command pairs).
- [x] Blueprint-required recon capability IDs present/normalized (port-discovery, service-fingerprint, url-harvesting, js-analysis, git-exposure, snmp-smb-ldap, cloud-storage, osint-people, takeover, screenshot, vhost, plus prior pipeline caps).
- [x] Runner enforces scope on recon host-like output lines and strips common banner noise before parse/proof; empty outputs write typed `empty_reason`.
- [x] Real catalog contract test + post-processor fixtures/golden tests + script-runner integration test pass.
- [x] Catalog/schema/duplicate checks and structural smoke pass.
- [x] Local lab smoke harness passes (wildcard/DNS scope fixtures, soft-404/empty_reason case, CDN/origin-style JSON fixtures, dangling-CNAME-style artifact flow) via `scripts/smoke-recon-lab.sh`.
- [ ] Full external live-tool lab matrix (real DNS wildcard + soft-404 + CDN front + dangling CNAME on network) - requires dedicated environment/targets not available in this workspace.
