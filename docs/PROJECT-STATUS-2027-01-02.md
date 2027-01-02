# 84n Project Status Audit - 2027-01-02

This is the evidence-based snapshot before the v4.0.0 replan and phase-script
advancement program. It records what exists on `main`, what is only planned,
what is stale or incomplete, and what "working 3.5.0" was missing.

Baseline commit: `a238531` (`main`, synced with `origin/main` at audit start).

## 1. Executable summary

| Area | Status | Evidence |
|---|---|---|
| v2.0.0 implementation on `main` | Implemented and pushed | `a238531`, `f76e29e`; v2 routes in `engine/crates/e84n-api/src/v2.rs:69-101` |
| v2.0.0 release/tag | NOT released | `git tag --list` returns no tags; release checklist in `docs/releases/v2.0.0-plan.md` is unchecked |
| v3.0.0 platform | NOT implemented | Only docs/tickets exist: `docs/releases/v3.0.0-plan.md`, `docs/tickets/V3-T000.yaml` |
| v3.5.0 lethal | NOT implemented | Only docs/tickets exist: `docs/releases/v3.5.0-plan.md`, `docs/tickets/V35-T000.yaml` |
| Working 3.5.0 | NOT achieved | No AI operator, no worker queue, no C2 API/tables, no payload generation, no output DB |
| v4.0.0 replan | Started 2027-01-02 | `docs/releases/v4.0.0-plan.md`, `docs/PHASE-SCRIPTS-ADVANCEMENT.md`, ADR 0002 |
| Phase scripts | 11 scripts, large but mechanically basic | 80,281 lines total; 282 capabilities and 3,573 operations analyzed below; all manifests lack `chain`, no result-envelope producer |
| Phase blueprints | Partial and stale | Only `docs/phases/recon.md` and `docs/phases/ctf.md`; both describe older action counts/schema than current scripts |
| UI | v2 auth + dossier + old screens | 9 routed screens; no C2, AI operator, payload forge, output picker, or credential/loot workflow |
| Documentation | v2 complete, v3/v3.5 only plans, v4 absent before this audit | `docs/README.md`, `README.md` still led with v1.5 baseline language |
| Release tags | None | `git tag --list` empty |

## 2. What was actually completed

### v2.0.0 foundation (implemented, not tagged)

- Storage migration 005 with tenants, users, sessions, API keys, targets,
  graph nodes, edges, findings_norm, artifacts, audit_log, egress_profiles,
  phase_state, and v1_runs view:
  `engine/crates/e84n-storage/migrations/005_v2_core.sql`.
- Postgres DDL port exists (not the live runtime): ADR 0001,
  `engine/crates/e84n-storage/migrations_pg/0001_init_v2_core.sql`.
- Argon2id/JWT auth, RBAC, tenant scoping, encrypted credentials, audit hash
  chain, dossier graph, orchestrator state machine, and egress policy are wired
  in `engine/crates/e84n-api/src/v2.rs` and storage tests.
- UI login, token handling, 401 logout, Dossier flag, and owner-only terminal
  gate are present in `ui/src/app/App.tsx` and `ui/src/screens/Login.tsx`.
- Dockerfile, compose, Caddyfile, CI skeleton, e2e harness, and phase manifest
  plus result schemas exist.

### v2 gaps against its own release plan

- Release checklist is not checked and no `v2.0.0` git tag exists.
- Runtime storage is SQLite; Postgres is a DDL port only (accepted in ADR 0001
  but still a v3+ migration item).
- CI/SBOM/cargo-deny/Trivy evidence was not present in this audit.
- `engine/crates/e84n-api/src/jobs.rs` keeps active results/channels/cancel
  handles in process memory; there is no worker queue or lease model.
- E2E PASS is historical in docs; this audit environment has no `cargo` binary
  and no `ui/node_modules`, so compile/E2E gates could not be rerun here.

## 3. What was NOT done for v3.0.0 and v3.5.0

### AI operator

No AI implementation exists in engine or UI. Search finds only planned docs:
- No `/api/v2/ai/*` route in `engine/crates/e84n-api/src/main.rs:163-204` or
  `v2.rs:69-101`.
- No `ai_sessions`, `ai_messages`, `ai_tool_calls`, or `ai_budgets` tables in
  migration 005.
- No AI screen in `ui/src/app/App.tsx:25` screen union.
- `ABLITERATOR_API_KEY` added locally in `.env` and `~/.bashrc` is unused by
  code. The AI adapter/provider config is still greenfield.

### Workers, queues, and distributed execution

- No `workers` or `job_leases` tables.
- No heartbeat/lease API.
- Runs are spawned as local Tokio tasks in `jobs.rs`; restart persistence
  exists for run rows but not for resumable worker leases.

### C2 / post-exploitation

- No `c2_profiles`, `c2_listeners`, `c2_sessions`, `c2_tasks` tables.
- No `/api/v2/c2/*` routes.
- No Sliver/Havoc adapter.
- No C2 UI page, session monitor, task queue, or reconnect control.
- Phase scripts have command actions for C2/persistence/lateral but results are
  not promoted into first-class sessions/loot entities.

### Payload generation

- Payload API only lists/downloads/deletes files already in the payload
  directory: `engine/crates/e84n-api/src/main.rs:1144-1257`.
- There is no `POST /api/v1/payloads/generate` or build-job endpoint.
- `ui/src/screens/Payloads.tsx` is a read-only file table (name, capability,
  created, copy/download). It cannot configure or generate payloads.
- `scripts/phases/payload/payload.py` has 21 capabilities and 254 operations
  (e.g. msfvenom args) but its manifest is schema 1 and actions mostly emit
  tool text rather than saving a normalized generated payload into the vault.

### Output database and output-as-input selection

- No generic `outputs` / `run_outputs` table in migration 005.
- Results are stored as run rows plus per-run files; outputs are not modeled as
  selectable, timestamped, source-tagged entities.
- Input specs are plain text/url/domain/etc. There is no input type or binding
  that lets an action choose a prior output. `ui/src/screens/CapabilityWorkspace.tsx`
  renders payload datalist only for payload-like inputs, no output picker.
- Scripts cannot receive a selected prior run/output artifact as structured
  input; there is no `--input-output`, `E84N_INPUT_OUTPUT`, or binding resolver.
- UI has no filtered dropdown showing "action name + timestamp" for compatible
  prior outputs.

### Parser/normalization pipeline

- Engine has many parsers in `engine/crates/e84n-core/src/parser.rs`, but
  phase manifests overwhelmingly declare `parser: lines` (or `json`), leaving
  structured tool output under-parsed.
- Processed output is still heuristic harvest text plus findings/assets; there
  is no per-phase staged parser pipeline with schema evolution, confidence, and
  evidence refs from script result envelopes.
- No script writes the `84n.phase.result.v1` envelope declared in
  `schemas/phase-result.schema.json`; no `E84N_RESULT_PATH` / `--json-result`
  implementation was found in scripts.

## 4. Phase script state at audit

Command: `python3 <script> --manifest` for all eleven scripts.

| Script | Lines | Manifest schema | Capabilities | Operations | Chain fields | Result envelope | Parser quality |
|---|---:|---:|---:|---:|---:|---|---|
| `scripts/phases/recon/recon.py` | 2,489 | 3 | 35 | 351 | 0 | none | `lines` only in manifest |
| `scripts/phases/surface/surface.py` | 1,013 | 1 | 31 | 357 | 0 | none | `lines` only |
| `scripts/phases/vulnerability/vulnerability.py` | 1,928 | 3 | 22 | 258 | 0 | none | `lines`/`json` |
| `scripts/phases/payload/payload.py` | 12,857 | 1 | 21 | 254 | 0 | none | `lines` only |
| `scripts/phases/exploitation/exploitation.py` | 22,536 | 1 | 27 | 431 | 0 | none | `lines`/`json` |
| `scripts/phases/escalation/escalation.py` | 2,750 | 3 | 32 | 376 | 0 | none | `lines` only |
| `scripts/phases/credentials/credentials.py` | 2,237 | 3 | 25 | 286 | 0 | none | `lines` only |
| `scripts/phases/lateral/lateral.py` | 2,818 | 3 | 34 | 383 | 0 | none | `lines` only |
| `scripts/phases/persistence/persistence.py` | 12,100 | 1 | 19 | 228 | 0 | none | `lines` only |
| `scripts/phases/wireless/wireless.py` | 17,524 | 1 | 21 | 358 | 0 | none | `lines` only |
| `scripts/phases/ctf/ctf.py` | 2,029 | 6 | 15 | 291 | 0 | none (has its own solver CLI) | `lines` only |

Observed weaknesses:

1. **Schema drift**: manifests use schema 1, 3, and 6 instead of one contract.
2. **Mechanical actions**: most operations are one command template per action
   (or a small flat command list) with no explicit step DAG, typed inputs from
   prior outputs, required/optional step semantics, or artifact handoff.
3. **Raw output bloat**: output is mostly raw stdout/line lists; scripts emit
   human text rather than compact normalized assets/findings/evidence.
4. **No output graph**: no script writes a machine result envelope, output
   manifest, parser IDs per step, or source/timestamp metadata for UI selection.
5. **Hardcoded wordlists**: many scripts use `/usr/share/seclists/...` directly
   instead of `E84N_WORDLISTS_DIR` first.
6. **No cross-action reuse**: actions cannot automatically consume prior
   action outputs; user would need to copy files manually.
7. **Duplicate logic/monoliths**: exploitation, payload, persistence, and
   wireless contain thousands of templated actions, while CTF already has a
   sophisticated solver core (`ctf.py` hypotheses/flags/validation) that is not
   exposed through the common phase contract.
8. **Docs drift**: `docs/phases/ctf.md` claims 322 actions and 15 capabilities
   while the current manifest has 291; `docs/phases/recon.md` describes schema 3
   with 32 capabilities and 1-3 actions each, while current recon has 35
   capabilities and 10 actions each; nine phases have no blueprint at all.

## 5. UI current state

Existing routed screens (`ui/src/app/App.tsx:25`):
`dashboard`, `capability`, `reports`, `payloads`, `providers`, `jobs`, `run`,
`dossier`.

Missing pages/workflows:
- C2 server/session/task console and reconnect controls.
- Payload forge: choose type/platform/encoder/listener, generate, preview,
  save to vault, download, delete, attach to exploitation.
- Output picker inside action inputs: filtered by compatible source action and
  timestamp, no global output-management screen required.
- AI operator chat/transcript, provider/model config, dry-run/approval toggles,
  token/cost budget, kill switch.
- Credential vault, loot/evidence, findings triage, approval queue.
- Better accessibility (focus management, ARIA live regions, keyboard flows,
  confirmations/toasts, loading states, command palette actions, responsive nav).

Preserve brand/design tokens from `ui/src/styles/global.css:1-8` (orange accent
`#F2780C`, dark `#0D0D0D`, light `#F2F1F2`, mono-first typography) while
modernizing layout and flow.

## 6. Documentation state

- Current authoritative ledger is stale at v2 completion in
  `docs/STATE-OF-THE-UNION.md` tail (previous entry says next is v3.0.0).
- `docs/README.md` and `README.md` still describe v1.5.0 baseline as primary.
- v2 plan says complete but release checklist and tag are pending.
- v3.0.0 and v3.5.0 are only plan documents; no implementation tickets beyond
  `V3-T000` and `V35-T000`.
- Phase scripts docs are incomplete and stale (only recon and CTF).
- v4.0.0 replan did not exist.

## 7. Honest answer to "has 3.5.0 been achieved?"

No. v2.0.0 core was implemented and pushed to `main`, but:
- no `v2.0.0` tag/release exists,
- v3.0.0 platform scope is 0% implemented outside docs,
- v3.5.0 lethal scope (C2, payload forge, output database, approvals) is 0%
  implemented outside docs,
- AI integration is not implemented and `ABLITERATOR_API_KEY` is unused,
- phase scripts are large but not yet the advanced chained/parsed/output-aware
  system the platform needs.

The 2027-01-02 replan defines v4.0.0 as the single target release umbrella and
makes phase-script advancement the primary implementation track, one script at
a time with commit/push/approval after each.
