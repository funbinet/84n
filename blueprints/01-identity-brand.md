<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 01 - Identity and Brand

## Name

**84N** is the product name. Use `84N` in UI, docs, headings, and package names where appropriate.

## Brand Direction

| Attribute | Direction |
|:---|:---|
| Tone | Technical, direct, operator-focused |
| Visual style | Stark, high-contrast, minimal, no decorative noise |
| Primary accent | `#F2780C` |
| Default mode | Dark |

## Logos

| Asset | Usage |
|:---|:---|
| `assets/brand/84n-white.png` | Default logo, dark backgrounds, favicon/default browser icon |
| `assets/brand/84n-black.png` | Light backgrounds/light mode UI |

Rules:
- Do not stretch, recolor, or add effects to logos.
- Keep clear space around the mark.
- Use the white logo as the default repository/social preview source unless a light-surface context requires black.

## Voice

- Use short, clear, technical language.
- Prefer actionable status labels (`QUEUED`, `RUNNING`, `OK`, `FAILED`, `MISSING`).
- Avoid marketing-heavy copy in operator workflows.
- Avoid em dashes in UI copy, docs, and commit messages.

## Naming Conventions

| Item | Convention |
|:---|:---|
| Product | `84N` |
| Engine binary | `84n-engine` |
| Data paths | `./data/...` on host |
| Capability IDs | `phase.capability-name` |
| API base | `/api/v1` |

## v2.0.0+ Addendum
See `blueprints/00-overview.md` and `blueprints/13-24` for the authoritative target architecture (multi-tenant dossier graph, orchestrator, egress/C2/AI, deployment, CI/DR). This file remains v1.5.0 baseline evidence.
