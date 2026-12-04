<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 01 - Identity & Brand

## 1. Name

| Form | Use |
|---|---|
| `84N` | Product name, headings, UI wordmark text |
| `84n` | repo, package, container, image, filesystem identifiers |
| `E84N_` | environment variable prefix (shell-safe) |

## 2. Brand Positioning

84N is an operator-grade security framework: precise, fast, portable, and disciplined. The brand should feel technical and controlled, not decorative or noisy.

### Voice

- Direct
- Technical
- Calm under pressure
- Evidence-oriented
- No hype

## 3. Logos

| Asset | File | Use |
|---|---|---|
| Light logo | `assets/brand/84n-white.png` | Dark backgrounds, dark mode header, docs header |
| Dark logo | `assets/brand/84n-black.png` | Light backgrounds, light mode header |

### Usage Rules

- Do not stretch or distort.
- Maintain clear space around logo.
- Use white logo on dark surfaces, black logo on light surfaces.
- Docs use `84n-white.png` centered at top.
- Do not recolor logos outside provided assets except generating standard favicon/app icons from them.

## 4. Color Palette (Strict)

| Token | Hex | Role |
|---|---|---|
| `--accent` | `#F2780C` | Primary action, focus, active state |
| `--light` | `#F2F1F2` | Light surface / dark-mode foreground |
| `--muted-light` | `#A6A6A6` | Muted dark-mode text/border |
| `--muted-dark` | `#595959` | Muted light-mode text/border |
| `--dark` | `#0D0D0D` | Dark surface / light-mode foreground |
| `--positive` | `#00FF00` | Positive feedback only |
| `--negative` | `#FF0000` | Negative feedback only |

### Rules

- No additional colors.
- No shades, tints, gradients, or opacity-based palette variants for normal UI styling.
- Red/green only for feedback/status meaning.
- Accent is for direction and interaction, not large-area decoration.

## 5. Typography

| Use | Style |
|---|---|
| UI text | Clean geometric/grotesk sans (self-hosted in app) |
| Logs/commands/code/IDs | Monospace (self-hosted in app) |
| Headings | Sans, strong weight, tight spacing |
| Body | Sans, regular/medium, high readability |

Typography must remain readable at dense operator layouts.

## 6. Iconography

- Simple line/outline icons.
- Icon color follows current theme foreground/muted/accent rules.
- Status icons may use green/red only when conveying feedback.

## 7. Naming Conventions

| Entity | Convention | Example |
|---|---|---|
| Container | `84n` | `84n` |
| Image | `84n:<tag>` | `84n:local` |
| Compose project | `84n` | `name: 84n` |
| DB file | `84n.db` | `/app/data/db/84n.db` |
| Env vars | `E84N_*` | `E84N_BIND` |
| API base | `/api/v1` | `/api/v1/runs` |
| Docs header | centered white logo | `84n-white.png` |