<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 02 - Design System

## Color Palette

Only these colors are used (plus transparency where needed for overlays):

| Token | Hex | Role |
|:---|:---:|:---|
| Accent | `#F2780C` | Primary action, focus, active state |
| Light | `#F2F1F2` | Light surface / dark-mode foreground |
| Muted Light | `#A6A6A6` | Muted text/borders in dark mode |
| Muted Dark | `#595959` | Muted text/borders in light mode |
| Dark | `#0D0D0D` | Dark surface / light-mode foreground |
| Positive | `#00FF00` | Success/positive only |
| Negative | `#FF0000` | Error/negative only |

## Theme Behavior

| Mode | Background | Foreground | Muted |
|:---|:---:|:---:|:---:|
| Dark (default) | `#0D0D0D` | `#F2F1F2` | `#A6A6A6` |
| Light | `#F2F1F2` | `#0D0D0D` | `#595959` |

## Typography

| Role | Font |
|:---|:---|
| Default UI | JetBrains Mono |
| Alternate UI | Iosevka |
| Alternate UI | Cascadia Code |

Font selection is user-controlled in the header settings dropdown and persisted locally.

## Layout Rules

- No decorative gradients or color noise.
- Full-width workspace content; avoid centered max-width containers that create negative space.
- Section titles are centered and separated by dividers where the screen uses segmented panels.
- Tables use full-width rows and consistent column separators.
- Mobile layout must not introduce horizontal overflow.

## Core Components

| Component | Rule |
|:---|:---|
| Header | Logo left, centered search, settings dropdown right. Mobile menu toggle appears before logo. |
| Side Panel | Collapsed by default; phases/capabilities navigable; active item outlined. |
| Capability Workspace | Input parameters and execution log are paired; output is full width below. |
| Buttons | Icon/action buttons use accent on active/focus; destructive/failed states use negative. |
| Forms | Invalid required fields show red outline/message and block execution. |
| Availability bars | Show slider + percentage. |

## Accessibility

- Keyboard-focusable controls.
- Visible focus/active states.
- Status never conveyed by color alone; labels are included.
- Minimum touch target size respected for icon buttons.

## v2.0.0+ Addendum
See `blueprints/00-overview.md` and `blueprints/13-24` for the authoritative target architecture (multi-tenant dossier graph, orchestrator, egress/C2/AI, deployment, CI/DR). This file remains v1.5.0 baseline evidence.
