<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 09 - Frontend

## UI Stack

- React + TypeScript + Vite
- Custom CSS following 84N design system
- REST + WebSocket integration with engine API

## Main Screens

| Screen | Description |
|:---|:---|
| Dashboard | Overview metrics, phase usage, capability counts, provider availability, recent runs. |
| Capability Workspace | Capability header/meta, per-action selector, validated inputs, live stage progression + command/error panel, raw output stream, capability run history. |
| Run Detail | Dedicated run screen (stats, inputs, processed/raw toggle, editable+saveable processed output, raw read-only, findings/assets, download actions). |
| Logs | Run history list; clicking a run opens Run Detail. |
| Providers | Provider list with install action and detail popup, credentials form/list, per-phase provider availability. |
| Reports | Report list and preview panel with edit/save flow. |

## Layout Rules

- Header: logo left, search center, settings right. Mobile menu toggle appears before logo.
- Sidebar: collapsed by default, phase icons visible in collapsed state, capability navigation in expanded state.
- Workspace: full-width layout (no centered max-width container).
- Responsive: mobile/tablet/desktop without horizontal overflow.

## Capability Workspace Behavior

- Required inputs validated before execution.
- Invalid inputs show red outline and message.
- Execution/input panels are side-by-side on large screens.
- Real-time stage chain: `PREPARE -> EXECUTE -> CAPTURE -> HARVEST -> COMPLETE/FAILED` (state-aware colors/animation).
- Command panel shows command + copy action and terminal error/exit code.
- Output section shows live raw output; `PROCESSED` button opens Run Detail.
- Capability run history is shown below output.

## Run Detail Behavior

- Back returns to originating screen (Logs or Capability).
- Processed output is editable/savable; raw output is read-only.
- Raw/processed downloads available.
- Findings/assets shown side-by-side on large screens.

## Settings

Settings dropdown controls:
- theme toggle (shows target mode)
- autosave reports
- reports path
- bind address
- font (JetBrains Mono, Iosevka, Cascadia Code)
- host OS selector (AUTO/ARCH/DEBIAN)
- sudo enable + password (press/hold reveal, save on edit/blur)

## v2.0.0+ Addendum
See `blueprints/00-overview.md` and `blueprints/13-24` for the authoritative target architecture (multi-tenant dossier graph, orchestrator, egress/C2/AI, deployment, CI/DR). This file remains v1.5.0 baseline evidence.
