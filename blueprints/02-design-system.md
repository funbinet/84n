<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 02 - Design System

## 1. Theme Model

84N supports **Dark** and **Light** modes. Default is **Dark**.

### Dark Mode Tokens

| Token | Value |
|---|---|
| `--bg` | `#0D0D0D` |
| `--fg` | `#F2F1F2` |
| `--muted` | `#A6A6A6` |
| `--border` | `#A6A6A6` |
| `--accent` | `#F2780C` |
| `--positive` | `#00FF00` |
| `--negative` | `#FF0000` |

### Light Mode Tokens

| Token | Value |
|---|---|
| `--bg` | `#F2F1F2` |
| `--fg` | `#0D0D0D` |
| `--muted` | `#595959` |
| `--border` | `#595959` |
| `--accent` | `#F2780C` |
| `--positive` | `#00FF00` |
| `--negative` | `#FF0000` |

## 2. Theme Toggle

- Located in **header right side, near settings icon**.
- Toggles dark/light globally.
- Default: dark on first load.
- Persisted in local storage for instant boot and in backend settings for persistence.

## 3. Layout

84N keeps a stable operator layout:

```text
┌──────────────────────────────────────────────────────────────┐
│ Header: logo / context                     theme   settings │
├───────────────┬──────────────────────────────────────────────┤
│ Sidebar       │ Main Workspace                               │
│ Dashboard     │                                              │
│ Phases        │  Screen content                              │
│ Reports       │                                              │
│ Providers     │                                              │
│ Jobs          │                                              │
│ Settings      │                                              │
└───────────────┴──────────────────────────────────────────────┘
```

### Capability Workspace Layout

```text
[Capability header]
[Action/group selector]
[01 INPUT PARAMETERS]
[02 EXECUTION LOG]
[03 OUTPUT: RAW | FINDINGS | ASSETS] [Save]
```

## 4. Components

### Buttons
- Default: transparent/bg surface + border + fg text.
- Primary: accent border/text or accent fill with dark text.
- Disabled: muted border/text.
- Destructive: red only when semantically destructive/error.

### Inputs
- Border: muted.
- Focus: accent.
- Error: red border/message.
- Labels always visible.

### Tabs
- Inactive: muted.
- Active: accent border/text.
- Counts displayed in tab labels.

### Badges
- Bordered pills.
- Neutral badges use fg/muted/accent.
- Success/failure badges may use green/red.

### Log Viewer
- Monospace.
- Default text fg.
- stderr/error red.
- success markers green.
- Auto-scroll with user lock/unlock.

### Tables
- Dense rows, clear borders, monospace for IDs/paths/commands.
- Empty state text explicit.

## 5. Accessibility

- Keyboard focus visible (accent).
- Theme toggle keyboard operable.
- Do not convey status by color alone; include labels/icons/text.
- Contrast must remain readable in both modes.
- Motion minimal; respect reduced-motion preference.

## 6. Content Rules

- Show command preview before/with execution.
- Show exit code, status, duration.
- Show stderr separately or clearly marked.
- Show "No output produced" when stdout empty.
- Show "No parsed findings/assets" distinctly from "no output".