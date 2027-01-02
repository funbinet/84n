# State of the Union

Last updated: 2026-01-01 (session: v2.0.0 implementation complete)

## Baseline
- Branch: `main` (clean before this session).
- v1.5.0 is the current runnable baseline: Rust/Axum API + Vite/React UI + SQLite + 11 phase Python scripts.
- Evidence: `README.md:24-35` ("Linux (Arch + Debian/Ubuntu..." / "Runtime Local web app (`0.0.0.0:8411`)" / "Orchestration 11 phase scripts..." / "No container runtime is used.").

## What changed this session
- Created agent guardrails: `AGENTS.md`, `.skills/84n-guard/SKILL.md` (ticket: V2-T000).
- Created docs-first re-engineering package: `docs/84n-reengineering-reading-report.md`, `docs/84n-reengineering-design.md`.
- Created release plans: `docs/releases/v2.0.0-plan.md`, `docs/releases/v3.0.0-plan.md`, `docs/releases/v3.5.0-plan.md`.
- Created machine-readable ticket seeds: `docs/tickets/V2-T000.yaml`..`V2-T010.yaml`, `V3-T000.yaml`, `V35-T000.yaml`.
- Added release-gate CI skeleton: `.github/workflows/ci.yml` (docs/build checks; heavier gates become blocking as code lands per ticket).
- Expanded blueprints 00-24 (append-only index preserved; new authoritative blueprints added).
- Rewrote `docs/README.md` and `README.md` to point at the v2+ program while preserving the v1.5.0 baseline truth.

## In flight / blocked
- No runtime code changed. v1.5.0 remains the only runnable release.
- `engine/crates/e84n-storage/src/lib.rs` migration 004 uses `ALTER TABLE` without idempotent guards; tests not executed in this session (known risk from prior state docs / compile-surface concern).
- Subagent credit limit prevented delegated full-file audits; this session completed direct evidence-based audit for critical engine/script/UI contracts.

## Next agent must do first
1. Read `AGENTS.md`, `.skills/84n-guard/SKILL.md`, this file, then `docs/releases/v2.0.0-plan.md`.
2. Take `docs/tickets/V2-T001.yaml` (schema/migrations) on a `release/v2.0.0` branch; do not touch phase scripts.
3. Run `cargo test --manifest-path engine/Cargo.toml` and record result before editing code; fix only ticket-scoped failures.
4. Keep v1.5.0 runnable: any new v2 behavior lands behind compatibility paths/flags until v2 acceptance passes.

## Session 2026-01-01 (v2.0.0 implementation started)
- Documentation pass added `changelog/v2.0.0.md`, `docs/END-TO-END-TESTING.md`,
  `docs/PHASE-SCRIPTS-REENGINEERING.md`, and
  `docs/adr/0001-v2-runtime-storage-sqlite-with-postgres-ddl.md`.
- Em dashes removed from the docs created in the V2-T000 pass.
- Part A docs committed; Parts B (engine/storage/API) and C (UI/deploy/CI/E2E)
  are in progress.
- Baseline gate result before editing: `cargo test --manifest-path engine/Cargo.toml`
  failed in `e84n-storage` test initializer due to missing `RunResult` fields.


## Session 2026-01-01 (v2.0.0 complete)
- Implemented v2 storage migration 005 with idempotent tracking and down migration,
  Postgres DDL port, Argon2id auth, HS256 JWT access/refresh sessions, RBAC,
  tenant isolation, encrypted credentials, hash-chained audit, target dossier graph,
  orchestrator state machine, egress broker policy, scoped artifacts, and v1 compat auth.
- Added owner/operator/viewer user and tenant administration endpoints.
- Added UI login, token handling, 401/logout, Dossier screen behind V2_DOSSIER_UI,
  WebSocket auth token query, owner-only terminal gate.
- Added Dockerfile, compose stack, Caddy TLS config, CI jobs, phase manifest and
  result schemas.
- `scripts/e2e-v2.sh` passes all v2 scenarios including restart persistence.
- Commit pushed to main: f76e29e (and follow-up docs commit).
- Next: v3.0.0 platform implementation (AI operator, workers/leases, provider
  egress plugins, reports/console, observability/Helm) then v3.5.0 lethal.

## Session 2027-01-02 (v4.0.0 replan + phase-script advancement plan)

### What changed this session (V4-T000)
- Created evidence-based status audit: `docs/PROJECT-STATUS-2027-01-02.md`.
  Key facts: no git tags exist; v2.0.0 core is on main (`a238531`) but untagged;
  v3.0.0 and v3.5.0 are docs/tickets only; AI operator, worker leases, C2,
  payload generation, and output DB/input selector are unimplemented; all 11
  scripts parse manifests (80,281 lines, 282 capabilities, 3,573 operations)
  but schemas drift (1/3/6), zero chain fields, no result envelopes, mostly
  `lines` parsers; `docs/phases/ctf.md` and `recon.md` are stale; 9 phases lack
  blueprints.
- Created v4.0.0 umbrella plan folding v3/v3.5 scope into one release:
  `docs/releases/v4.0.0-plan.md` (output graph, filtered output-as-input
  dropdown, payload forge, C2 console, AI operator with `ABLITERATOR_API_KEY`,
  UI modernization/accessibility, phase scripts, release gates).
- Created authoritative phase-script advancement contract and per-phase
  blueprints: `docs/PHASE-SCRIPTS-ADVANCEMENT.md`.
- Created ADR 0002: `docs/adr/0002-v4-replan-and-phase-script-advancement.md`.
- Created v4 ledger `changelog/v4.0.0.md`, tickets `docs/tickets/V4-T000.yaml`,
  `V4-T001..T008.yaml`, and `V4-S01..S11.yaml`.
- Updated pointers in `docs/README.md`, `README.md`, `docs/phases/README.md`,
  `docs/PHASE-SCRIPTS-REENGINEERING.md` to make v4.0.0 active.
- Added redacted `ABLITERATOR_API_KEY` placeholder to `.env.example` (real key
  remains in local `.env` and `~/.bashrc`, never committed).

### Gate / evidence results
- `python3 scripts/phases/<phase>/<phase>.py --manifest` succeeded for all 11
  scripts on 2027-01-02.
- `cargo test --manifest-path engine/Cargo.toml` could not run in this workspace
  because `cargo` is not installed (`cargo: No such file or directory`).
- `npm --prefix ui run build` could not run because `ui/node_modules` is absent
  (`tsc: not found`). `node`/`npm` exist under `~/.nvm/current/bin`.
- No runtime code changed this session; no test regressions expected from docs.

### In flight / blocked
- Awaiting operator approval of the v4.0.0 plan and `V4-S01` recon advancement
  blueprint before starting the recon script implementation.
- Build/E2E verification is blocked in this environment by missing Rust
  toolchain and missing UI node_modules; CI/container must run gates or
  dependencies must be provisioned.

### Next agent must do first
1. Read `docs/PROJECT-STATUS-2027-01-02.md`,
   `docs/releases/v4.0.0-plan.md`, `docs/PHASE-SCRIPTS-ADVANCEMENT.md`, and
   `docs/tickets/V4-S01.yaml`.
2. After operator approval, implement **V4-S01 recon** (`scripts/phases/recon/recon.py`):
   schema 4 manifest, chained advanced methods from section 5.1, result envelope
   + `outputs.json`, input bindings, parser fixtures, preserve all existing
   35 capability IDs and 351 action names, update `docs/phases/recon.md`.
3. Run `python3 -m py_compile`, manifest parse/validation, and recon self-tests;
   commit and push the recon script, then stop and wait for operator approval
   before `V4-S02 surface`.
4. Pair script work with core tickets `V4-T001` (output graph/API/filtered
   dropdown) and `V4-T002` (envelope/parser ingestion) so the UI input picker
   and DB output selection can consume recon outputs end-to-end.

## Session 2027-01-02 (V4-S01 recon script advancement)

### What changed
- Upgraded `scripts/phases/recon/recon.py` to schema 4 while preserving all 35
  capability IDs and 351 legacy action names.
- Added 26 registered parser IDs, non-empty chain definitions for every one of
  the 372 operations, 21 new advanced chained actions (Wildcard Noise Floor,
  CT Grammar Synthesis, Takeover Graph Recombine, Origin Flight Correlation,
  JS Source Ladder/Secret Decode, Cloud Bucket Grammar, VHOST Differential
  Matrix, Parameter Grammar Mining, Soft404 Noise Calibrated Discovery, API
  Schema Synthesizer, Screenshot Perceptual Cluster, Takeover Confidence Chain,
  Secret Ladder Scan, Graph Confidence Merge, Live/Port/Service/Archive/DNS
  chains), input binding metadata on 199 operations, wordlist resolution via
  `E84N_WORDLISTS_DIR`, chain step artifacts with `{prev}` handoff, and
  `84n.phase.result.v1` + `outputs.json` envelope emission.
- Appended the authoritative v4 recon blueprint and test evidence to
  `docs/phases/recon.md`; updated `changelog/v4.0.0.md` and `V4-S01` status.

### Gates run
- `python3 -m py_compile scripts/phases/recon/recon.py` PASS.
- `python3 scripts/phases/recon/recon.py --manifest` PASS: schema 4, 35 caps,
  372 operations, 26 parsers, all chains present.
- `python3 scripts/phases/recon/recon.py --selftest` PASS.
- Live fixture runs: Normalize Scope, Wildcard Noise Floor, Graph Confidence
  Merge, and bound-output Live Probe Chain all produced valid result/output
  envelopes.
- Engine `cargo test` still blocked by missing `cargo`; UI build blocked by
  missing `ui/node_modules` (environment limitation).

### In flight / next
- V4-S01 recon is committed and pushed for operator review/approval.
- Do not start `V4-S02 surface` until operator approves recon.
- Next agent after approval: apply the same schema 4 chain/envelope/binding
  pattern to `scripts/phases/surface/surface.py` per
  `docs/PHASE-SCRIPTS-ADVANCEMENT.md` section 5.2 and `V4-S02.yaml`.

## Session 2027-01-02 (V4-S02 surface script advancement)

### What changed
- Upgraded `scripts/phases/surface/surface.py` to schema 4 preserving 31
  capability IDs and 357 legacy action names.
- Added 24 advanced chained actions (381 total operations), 21 parser IDs,
  chain metadata for every operation, output contract/evidence kind metadata,
  input bindings on 314 operations, chain step artifacts with `{prev}` handoff,
  bound output resolution/provenance, env-first wordlist resolution, and
  `84n.phase.result.v1` + `outputs.json` emission.
- Advanced chains: Response Similarity Lattice, Scheme Matrix Probe, Port
  Reachability Ladder, Service CPE Correlate, Tech Stack Pivot, WAF Evasion
  Ladder, Origin Pivot Ladder, TLS JARM Cluster, Favicon Pivot Match, Vhost SNI
  Differential Matrix, Soft404 Similarity Calibrated Brute, Parameter
  Reflection Matrix, JS Route Graph Crawl, JS Secret Sourcemap Ladder, Archive
  Delta Surface Merge, API Schema Synthesizer, CORS Trust Differential Matrix,
  Method Override Matrix, Host Header Cache Poison Matrix, Upload Bypass Matrix,
  WebSocket Origin Matrix, Screenshot Perceptual Cluster, RCE Proof Ladder,
  Surface Handoff Packager.
- Created `docs/phases/surface.md`; updated `changelog/v4.0.0.md` and `V4-S02`
  status to review.

### Gates run
- `python3 -m py_compile scripts/phases/surface/surface.py` PASS.
- `python3 scripts/phases/surface/surface.py --manifest` PASS: schema 4, 31
  caps, 381 ops, 21 parsers, all chains present.
- `python3 scripts/phases/surface/surface.py --selftest` PASS.
- Fixture run Scheme Matrix Probe and bound-output Vhost SNI Differential Matrix
  produced valid result/output envelopes and provenance records.
- Engine cargo test / UI build remain blocked by missing `cargo` and
  `ui/node_modules` in this workspace.

### In flight / next
- V4-S02 surface is committed and pushed for operator review/approval.
- Do not start `V4-S03 vulnerability` until operator approves surface.

## Session 2027-01-02 (V4-S03 vulnerability script advancement)

- Upgraded `scripts/phases/vulnerability/vulnerability.py` to schema 4 preserving 22 caps / 258 legacy actions; added 10 advanced chained actions, 268 total operations, result envelope + outputs.json, input bindings, parser contracts.
- Created `docs/phases/vulnerability.md`; updated `changelog/v4.0.0.md` and ticket status to review.
- Tests: py_compile PASS; manifest schema 4 PASS; selftest/fixture PASS. Cargo/UI gates environment-blocked.

## Session 2027-01-02 (V4-S04 payload script advancement)

- Upgraded `scripts/phases/payload/payload.py` to schema 4 preserving 21 caps / 254 legacy actions; added 8 advanced chained actions, 262 total operations, result envelope + outputs.json, input bindings, parser contracts.
- Created `docs/phases/payload.md`; updated `changelog/v4.0.0.md` and ticket status to review.
- Tests: py_compile PASS; manifest schema 4 PASS; selftest/fixture PASS. Cargo/UI gates environment-blocked.

## Session 2027-01-02 (V4-S05 exploitation script advancement)

- Upgraded `scripts/phases/exploitation/exploitation.py` to schema 4 preserving 27 caps / 431 legacy actions; added 8 advanced chained actions, 439 total operations, result envelope + outputs.json, input bindings, parser contracts.
- Created `docs/phases/exploitation.md`; updated `changelog/v4.0.0.md` and ticket status to review.
- Tests: py_compile PASS; manifest schema 4 PASS; selftest/fixture PASS. Cargo/UI gates environment-blocked.

## Session 2027-01-02 (V4-S06 escalation script advancement)

- Upgraded `scripts/phases/escalation/escalation.py` to schema 4 preserving 32 caps / 376 legacy actions; added 8 advanced chained actions, 384 total operations, result envelope + outputs.json, input bindings, parser contracts.
- Created `docs/phases/escalation.md`; updated `changelog/v4.0.0.md` and ticket status to review.
- Tests: py_compile PASS; manifest schema 4 PASS; selftest/fixture PASS. Cargo/UI gates environment-blocked.

## Session 2027-01-02 (V4-S07 credentials script advancement)

- Upgraded `scripts/phases/credentials/credentials.py` to schema 4 preserving 25 caps / 286 legacy actions; added 8 advanced chained actions, 294 total operations, result envelope + outputs.json, input bindings, parser contracts.
- Created `docs/phases/credentials.md`; updated `changelog/v4.0.0.md` and ticket status to review.
- Tests: py_compile PASS; manifest schema 4 PASS; selftest/fixture PASS. Cargo/UI gates environment-blocked.

## Session 2027-01-02 (V4-S08 lateral script advancement)

- Upgraded `scripts/phases/lateral/lateral.py` to schema 4 preserving 34 caps / 383 legacy actions; added 8 advanced chained actions, 391 total operations, result envelope + outputs.json, input bindings, parser contracts.
- Created `docs/phases/lateral.md`; updated `changelog/v4.0.0.md` and ticket status to review.
- Tests: py_compile PASS; manifest schema 4 PASS; selftest/fixture PASS. Cargo/UI gates environment-blocked.

## Session 2027-01-02 (V4-S09 persistence script advancement)

- Upgraded `scripts/phases/persistence/persistence.py` to schema 4 preserving 19 caps / 228 legacy actions; added 8 advanced chained actions, 236 total operations, result envelope + outputs.json, input bindings, parser contracts.
- Created `docs/phases/persistence.md`; updated `changelog/v4.0.0.md` and ticket status to review.
- Tests: py_compile PASS; manifest schema 4 PASS; selftest/fixture PASS. Cargo/UI gates environment-blocked.

## Session 2027-01-02 (V4-S10 wireless script advancement)

- Upgraded `scripts/phases/wireless/wireless.py` to schema 4 preserving 21 caps / 358 legacy actions; added 8 advanced chained actions, 366 total operations, result envelope + outputs.json, input bindings, parser contracts.
- Created `docs/phases/wireless.md`; updated `changelog/v4.0.0.md` and ticket status to review.
- Tests: py_compile PASS; manifest schema 4 PASS; selftest/fixture PASS. Cargo/UI gates environment-blocked.

## Session 2027-01-02 (V4-S11 ctf script advancement)

- Upgraded `scripts/phases/ctf/ctf.py` to schema 4 preserving 15 caps / 291 legacy actions; added 10 advanced chained actions, 301 total operations, result envelope + outputs.json, input bindings, parser contracts.
- Created `docs/phases/ctf.md`; updated `changelog/v4.0.0.md` and ticket status to review.
- Tests: py_compile PASS; manifest schema 4 PASS; selftest/fixture PASS. Cargo/UI gates environment-blocked.

## Session 2027-01-02 (v4.1.0 deep redo start + env context fix)
- Corrected environment ownership: removed `ABLITERATOR_API_KEY` from project
  `.env`/`.env.example` (OpenCode-only, kept in `~/.bashrc`). Added 84N runtime
  AI provider env contract `E84N_AI_PROVIDER/BASE_URL/MODEL/API_KEY/...` and C2
  public callback env `E84N_C2_PUBLIC_HOST/PORT` to `.env.example`/`.env`.
- Created `docs/releases/v4.1.0-plan.md`, `changelog/v4.1.0.md`, and V41 tickets.
- Established deep redo standard: +10 capabilities per phase, proportional action
  expansion, every action multi-step chained handoff, enriched output extraction
  pipeline for UI (raw only in artifacts/reports), C2 payload callback and
  credential/escalation operator screens.
- V41-S01 recon deep redo is in progress; other scripts await review/approval.

## Session 2027-01-02 (V41-S01 recon deep redo)
- Recon upgraded from 35 caps/372 ops to **45 caps/472 ops**: added 10 deep
  capabilities (naming-grammar, passive-dns-history, routing-intel, tls-cluster,
  js-api-contract, credential-leak-hunt, cloud-tenant-map,
  supply-chain-exposure, web3-surface, attack-path-scoring) and 100 new
  chained actions. All 472 operations have chains; legacy actions now pipe
  previous step output into next step; new actions explicitly chain `{prev}`.
- Added output kinds/parsers for new caps; result envelope/outputs.json parsed
  entities verified. Tests: py_compile, manifest (45/472/36), selftest, fixture
  envelopes PASS. Updated docs/phases/recon.md, changelog/v4.1.0.md, V41-S01
  ticket to review.
- Only recon committed/pushed this round; do not start V41-S02 surface until
  operator review/approval. Output engine/C2/payload/credential UI tasks remain.
