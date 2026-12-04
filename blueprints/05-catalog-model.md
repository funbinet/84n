<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 05 - Catalog Model

## 1. Catalog Purpose

The catalog defines every executable capability in 84N. It is the source of truth for phases, capabilities, operations, inputs, providers, parsers, risk/noise metadata, and execution defaults.

## 2. Catalog Metrics

| Metric | Value |
|---:|---:|
| Phases | 11 |
| Capabilities | 241 |
| Source format | TOML |
| Runtime | validated in-memory index |

## 3. Phases

| ID | Display | Capabilities |
|---|---|---:|
| `recon` | Reconnaissance | 22 |
| `surface` | Attack Surface | 22 |
| `vulnerability` | Vulnerability | 22 |
| `payload` | Payload | 21 |
| `escalation` | Escalation | 24 |
| `credentials` | Credentials | 22 |
| `lateral` | Lateral | 26 |
| `persistence` | Persistence | 19 |
| `exploitation` | Exploitation | 27 |
| `wireless` | Wireless | 21 |
| `ctf` | CTF Challenges | 15 |

## 4. Capability Schema

```toml
[[capability]]
id = "recon.archive-mining"
schema = 2
phase = "recon"
label = "ARCHIVE MINING"
summary = "Mine historical URL archives for forgotten endpoints and parameters"
risk = "R0"
noise = "silent"
mitre = ["T1595", "T1590"]
platforms = ["linux"]
privileges = ["none"]
network = true
requires = []
provides = ["asset:domain"]
parser = "lines"
timeout = 900
retry = 1
concurrency = 4
artifacts = ["text"]
reversible = false
cleanup = ""
chains = []
opsec_safe = true
native = false
shell_escape = true

[[capability.inputs]]
key = "domain"
type = "domain"
required = true
default = ""
help = "Target domain"

[[capability.provider]]
binary = "waybackurls"

[[capability.provider.operation]]
name = "Historical URLs"
args = ["{domain}"]
output = "lines"
network = true
timeout = 0
probe = false
stage = 1
```

## 5. Field Definitions

### Capability
- `id`: stable unique ID `<phase>.<slug>`.
- `phase`: one of 11 phase IDs.
- `risk`: `R0` passive to `R4` destructive/high impact.
- `noise`: `silent|low|medium|high|screaming`.
- `inputs`: typed user inputs.
- `providers`: binaries and operations.
- `parser`: default parser.
- `timeout`: default seconds.
- `shell_escape`: allows literal arg content; execution still argv-only.

### Input
- `key`: placeholder name.
- `type`: `domain|ip|cidr|url|port|path|file|text|number|bool|interface|username|email|hash|...`
- `required`, `default`, `help`.

### Operation
- `name`: UI label.
- `args`: argv template tokens.
- `output`: `lines|json|xml|text`.
- `timeout`: override or inherit.

## 6. Validation Rules

- Unique capability IDs.
- Valid phase ID.
- At least one provider and one operation.
- Every `{token}` resolves to declared input or allowed synthetic token (`{artifacts}`, `{wl:<id>}`).
- No empty argv element after resolution unless explicitly allowed.
- No shell execution mode.
- Timeouts > 0.
- Input keys unique per capability.

## 7. Catalog API Shape

```json
{
  "id": "recon.archive-mining",
  "phase": "recon",
  "label": "ARCHIVE MINING",
  "summary": "...",
  "inputs": [{"key":"domain","type":"domain","required":true}],
  "operations": [
    {"index":0,"name":"Historical URLs","binary":"waybackurls","output":"lines"}
  ]
}
```

## 8. Catalog Governance

- Catalog changes are versioned in git.
- Any catalog change updates catalog hash.
- Breaking schema changes require migration note and validator update.
- UI and API must never hardcode capability-specific behavior except approved metadata rendering.