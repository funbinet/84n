# Phase Blueprints

This folder contains professional, action-by-action blueprints for each 84N phase.

## Purpose
- Source of truth for operators and developers.
- Future source for an in-app documentation page.
- Must stay aligned with phase script manifests (`scripts/phases/*/*.py --manifest`) and real runtime behavior.

## Rules
- No table-only docs. Tables are allowed for indexes/matrices, but each capability and each action must be explained action-by-action.
- Keep IDs/names stable unless a breaking change is explicitly approved.
- Do not remove capabilities/actions during hardening; improve/fix them.
- Document real command intent (argv), required/optional inputs, defaults, expected output, failure modes, troubleshooting, and next steps.
- Output processing/harvest rules are global (parser/normalizer behavior), but each phase blueprint must explain what outputs to expect for its actions.

## Files
- `ctf.md` - CTF phase blueprint (pilot, action-by-action).
- `ctf-audit-matrix.md` - generated baseline inventory/matrix for CTF hardening.
- `<phase>.md` - future phase blueprints (same structure).

## Required Structure Per Phase Blueprint
1. Overview / scope / workflow
2. Global inputs, artifacts, and output-handling rules
3. How to run and interpret results in 84N
4. Capability index (table)
5. Capability sections (one per capability)
   - Purpose / when to use
   - Inputs and prerequisites
   - Expected outputs/evidence
   - Action-by-action sections (every action)
     - Action name / provider / command template
     - What it does
     - Inputs/defaults
     - Output/artifacts
     - Failure/timeout cases and fixes
     - Next recommended action(s)
6. Chained actions (5-in-1 workflows)
7. Troubleshooting
8. Smoke-test matrix/status
9. Known limits

## v4.0.0 advancement documentation (2027-01-02)
- Authoritative script contract and per-phase advancement blueprints:
  `../PHASE-SCRIPTS-ADVANCEMENT.md`.
- Per-phase docs to be created/updated as each script is advanced, in order:
  `recon.md`, `surface.md`, `vulnerability.md`, `payload.md`, `exploitation.md`,
  `escalation.md`, `credentials.md`, `lateral.md`, `persistence.md`,
  `wireless.md`, `ctf.md`.
- `surface.md` - v4.0.0 attack-surface blueprint created 2027-01-02.
- Existing `ctf.md` (322 actions claimed) and `recon.md` (older schema/action
  counts) are stale relative to current manifests (CTF 291 operations, recon 35
  capabilities / 351 operations) and must be reconciled during their V4-S
  updates.
- New phase docs must include: stable capability/action IDs, chain steps,
  parser IDs and output contracts, input binding/dropdown compatibility,
  failure/timeout/fallback matrix, advanced methodology, and smoke status.

- `vulnerability.md` - v4.0.0 vulnerability blueprint (schema 4).
- `payload.md` - v4.0.0 payload blueprint (schema 4).
- `exploitation.md` - v4.0.0 exploitation blueprint (schema 4).
- `escalation.md` - v4.0.0 escalation blueprint (schema 4).
- `credentials.md` - v4.0.0 credentials blueprint (schema 4).
- `lateral.md` - v4.0.0 lateral blueprint (schema 4).
- `persistence.md` - v4.0.0 persistence blueprint (schema 4).
- `wireless.md` - v4.0.0 wireless blueprint (schema 4).
- `ctf.md` - v4.0.0 ctf blueprint (schema 4).