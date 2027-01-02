# ADR 0002: Fold v3.0.0 and v3.5.0 into v4.0.0 and make phase-script advancement the primary track

## Status
Accepted 2027-01-02

## Context
- v2.0.0 core is on main (`a238531`), but no release tag exists.
- v3.0.0 (AI operator, console, workers, egress plugins, Helm) and v3.5.0
  (C2, payloads, post-exploitation, approvals) were planned only. Neither was
  implemented.
- The eleven phase scripts are large but mechanically basic: schema 1/3/6 drift,
  flat single-command actions, `lines` parser defaults, no chained artifact
  handoff, no structured result envelope, no saved output graph, no
  output-as-input selection, and no payload/C2 integration.
- The operator requested a single push toward a working v4.0.0 with advanced
  phases, selectable saved outputs, payload generation, C2 monitoring, AI
  integration, and a modern accessible UI, with scripts improved one at a time.

## Decision
1. Replace the separate v3.0.0 and v3.5.0 delivery track with a single v4.0.0
   umbrella release plan (`docs/releases/v4.0.0-plan.md`). Old v3/v3.5 plans
   remain as historical inputs and their scope is folded into v4.0.0.
2. Make phase-script advancement the primary implementation track, executed
   strictly one script at a time in order recon, surface, vulnerability,
   payload, exploitation, escalation, credentials, lateral, persistence,
   wireless, ctf. Each script is committed and pushed separately and waits for
   operator approval before the next.
3. Adopt schema 4 as the canonical phase-script manifest contract while the
   engine continues accepting legacy schema 1/3/6 manifests. Existing capability
   and action IDs are preserved; improvements are additive.
4. Make outputs first-class database entities with source action/timestamp
   metadata. Output selection lives inline in action inputs as filtered
   dropdowns, not a separate global output-management screen. Scripts consume
   bound outputs through engine-resolved paths/JSON and CLI/env bindings.
5. Fold payload forge, C2 console, AI operator (including
   `ABLITERATOR_API_KEY` OpenAI-compatible provider config), approvals, and UI
   modernization into v4.0.0.

## Consequences
- v2.0.0 can be tagged now or rolled into the v4.0.0 release checklist; the
  v4 plan records the decision point.
- Engine/API/UI work (output graph, parser ingestion, payload vault, C2, AI,
  accessibility) must support the script contract rather than lag behind it.
- Release ordering inside v4.0.0 matters: output DB + parser envelope should
  land before/alongside the first script (recon) so output-as-input works
  end-to-end.
- Old v3/v3.5 plan links remain valid historical references; `docs/README.md`
  and state docs now point to v4.0.0 as active.
