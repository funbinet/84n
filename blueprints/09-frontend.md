<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 09 - Frontend

## 1. UI Stack

- Vite
- React
- TypeScript
- Tokenized CSS (strict palette)
- WebSocket client for live run events

## 2. Screen Map

| Screen | Purpose |
|---|---|
| Dashboard | overview, recent runs, stats |
| Capability Workspace | select capability/operation, inputs, execute, logs, output |
| Reports | browse/view/download/delete reports |
| Providers | tool availability/probe matrix |
| Jobs | run history and details |
| Settings | theme, autosave, runtime/config preferences |

## 3. Capability Workspace

### Structure
1. Header (capability metadata, badges, status)
2. Action/group selector
3. `01 INPUT PARAMETERS`
4. `02 EXECUTION LOG`
5. `03 OUTPUT` with tabs `RAW | FINDINGS (n) | ASSETS (n)` and Save control

### Execute Flow
- Validate inputs client-side.
- Call plan endpoint.
- Call execute endpoint.
- Subscribe to WS events.
- Render live log.
- Fetch final output and render parsed findings/assets.

## 4. State Model

- `catalogStore`: phases/capabilities/operations.
- `runStore`: active run, logs, status, output.
- `reportsStore`: report list/detail.
- `settingsStore`: theme, autosave, preferences.
- `providersStore`: tool matrix.

## 5. UX Requirements

- Dark default, light toggle near settings.
- Same layout structure across app.
- Save button in output section right side.
- No raw-stdout JSON guessing for parsed tabs; use API parsed output.
- Explicit empty/error states.
- Keyboard accessible controls and visible focus.