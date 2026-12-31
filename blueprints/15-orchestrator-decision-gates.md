# Blueprint 15 - Orchestrator and Decision Gates

## State machine
`INIT -> RECON_PASSIVE -> RECON_ACTIVE -> ENUM_PORTS -> ENUM_WEB -> VULN_SCAN -> DECISION_GATE -> EXPLOIT -> VERIFY -> REPORT`
Terminal/side states: `PARKED`, `FAILED`, `CANCELLED`.

## PhaseResult
`{status: done|partial|failed|exploitable, findings, next_phase, evidence, errors, resume_cursor}`.

## Rules
- Deterministic rule gates first; LLM gate only on `ambiguous`.
- Backoff per phase: 5s,10s,20s,40s,64s max; then `PARKED`.
- `--resume` uses persisted `phase_state.resume_cursor` and last good artifact checkpoint.
- Killswitch parks phase, records audit event, rotates egress identity, requires explicit resume.
- No phase bypass without audit record and policy permission.

## v1.5.0 gap
- `run_chain` fires steps without dependency-safe sequencing and lacks persisted phase state (`engine/crates/e84n-core/src/runner.rs` chain behavior / jobs are memory only).

## Acceptance
- Transition tests for all legal/illegal edges.
- Resume-after-kill and killswitch-rotation tests pass.
