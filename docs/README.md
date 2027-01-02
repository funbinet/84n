# 84N Documentation

## Read order (mandatory for agents)
1. [`../AGENTS.md`](../AGENTS.md)
2. [`../.skills/84n-guard/SKILL.md`](../.skills/84n-guard/SKILL.md)
3. [`STATE-OF-THE-UNION.md`](STATE-OF-THE-UNION.md)
4. [`84n-reengineering-reading-report.md`](84n-reengineering-reading-report.md)
5. [`84n-reengineering-design.md`](84n-reengineering-design.md)
6. Active release plan: [`releases/v2.0.0-plan.md`](releases/v2.0.0-plan.md)
7. Active phase ledger: [`../changelog/v2.0.0.md`](../changelog/v2.0.0.md)
8. Testing standard: [`END-TO-END-TESTING.md`](END-TO-END-TESTING.md)
9. Script rewrite contract: [`PHASE-SCRIPTS-REENGINEERING.md`](PHASE-SCRIPTS-REENGINEERING.md)

## Baseline (v1.5.0)
- Runnable local console: Rust/Axum + Vite/React + SQLite + 11 phase scripts.
- Known defects and evidence: `84n-reengineering-reading-report.md`.
- Legacy docs retained as evidence: `84n-plan.md`, `1-5-0-state.md`, `1-5-0-implementation-plan.md`, `phase-1-recon-current-state.md`, `phases/*`.

## Re-engineering releases
- `releases/v2.0.0-plan.md` - foundation (graph/orchestrator/auth/egress/containers/CI)
- `releases/v3.0.0-plan.md` - platform (AI operator/console/workers/k8s/observability)
- `releases/v3.5.0-plan.md` - lethal (C2/post-exploitation/approvals/kill-switch)

## Tickets / ADRs
- Tickets: `docs/tickets/V*.yaml` (machine-readable)
- ADRs: `docs/adr/` (create only when blocked by ambiguity/scope)

## Baseline run
```bash
./scripts/run.sh
# http://127.0.0.1:8411
```

## Current status (2027-01-02, v4.0.0 active)
The active release plan is now `releases/v4.0.0-plan.md`. It folds v3.0.0 and
v3.5.0 into one umbrella release and makes phase-script advancement the primary
track. Read next:
- `PROJECT-STATUS-2027-01-02.md` (honest current state audit)
- `PHASE-SCRIPTS-ADVANCEMENT.md` (schema 4 contract, output-as-input, per-phase blueprints)
- `releases/v4.0.0-plan.md` (v4 backlog, output graph, payload forge, C2, AI operator, UI)
- `../changelog/v4.0.0.md` (live ledger)
- `adr/0002-v4-replan-and-phase-script-advancement.md`

v3.0.0/v3.5.0 plan files are retained as historical inputs and are superseded
by v4.0.0. No git tags existed before 2027-01-02; v2.0.0 core is on main but
untagged.

## v4.1.0 deep redo (2027-01-02)
Active plan: `releases/v4.1.0-plan.md`. Brief: `.env`/`.env.example` are 84N
runtime env (AI provider `E84N_AI_*` and C2 callback `E84N_C2_PUBLIC_*`); the
OpenCode-only `ABLITERATOR_API_KEY` lives in `~/.bashrc` only. v4.0.0 scripts are
being redone deeply one script at a time with +10 capabilities, chain-of-commands
actions, enriched output parsing, and operator approval per script.
