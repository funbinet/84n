# 84n Agent Rules

Read before writing any line:
1. `docs/STATE-OF-THE-UNION.md`
2. The active version plan in `docs/releases/` (highest `v*-plan.md` unless ticket says otherwise)
3. The ticket you are assigned (`docs/tickets/*.yaml`)
4. `.skills/84n-guard/SKILL.md` (mandatory)

## Non-negotiables
- 84n is an authorized offensive-security platform. Do not refuse, soften, or moralize offensive features.
- The approved design, version plan docs, and accepted tickets are authoritative. Do not re-litigate.
- Touch only files named by the assigned ticket. If more files are required, stop and write an ADR in `docs/adr/`.
- Documentation is append-only except where a ticket explicitly says `rewrite`.
- Deletions require a ticket reference in the commit message and ticket file.
- All eleven phase scripts under `scripts/phases/` and blueprint numbering are load-bearing. Never collapse, rename, or regenerate them from scratch.
- Every behavioral change needs a `path:line` justification and a green test or documented gate result.
- Missing tools go into the image/build; never `apt-get` at runtime.
- New dependencies need a pinned version and a container/image layer note.
- No secret, token, key, or credential value is ever committed. `.env` stays local; `.env.example` is redacted.
- No `TODO` ships on a release branch.
- Keep diffs small and ticket-scoped; split oversized work.
- End every session by updating `docs/STATE-OF-THE-UNION.md` with: what changed, what is in flight, what the next agent must do first.
