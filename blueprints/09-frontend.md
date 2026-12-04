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
| Capability Workspace | Capability header/meta, operation selector, input parameters, execution log, output (raw/findings/assets/json), export. |
| Logs | Run history list and run detail (inputs, stdout, findings, assets). |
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
- Execution log and input parameters are shown side-by-side on large screens.
- Output section is full width below.
- Output tabs: `RAW`, `FINDINGS`, `ASSETS`, `JSON`.
- Save/export supports format selection (JSON/CSV).

## Settings

Settings dropdown controls:
- theme (dark/light)
- autosave reports
- reports path
- bind address (display/config field)
- font (JetBrains Mono, Iosevka, Cascadia Code)
