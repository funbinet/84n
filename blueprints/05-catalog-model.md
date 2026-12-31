<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 05 - Catalog Model

## Source

The capability catalog is defined in:

```text
engine/catalog/capabilities.toml
```

It is loaded by the Rust engine at startup and exposed through the API.

## Model

| Entity | Description |
|:---|:---|
| Phase | Workflow group (e.g. recon, surface, vulnerability). |
| Capability | A user-facing action in a phase. |
| Provider | A binary/tool that can perform the capability. |
| Operation | A concrete command shape (argv template) under a provider. |
| Input | Typed required/optional parameter used by operation templates. |

## Schema (Current)

The catalog uses nested schema 2:

- `[[capability]]` defines capability metadata and inputs.
- `[[capability.provider]]` defines provider binary.
- `[[capability.provider.operation]]` defines operation name/args/output/timeout.

### Example

```toml
[[capability]]
id = "recon.subdomain-discovery"
phase = "recon"
label = "SUBDOMAIN DISCOVERY"
risk = "R1"
noise = "low"
parser = "lines"
timeout = 900

inputs = [
  { key = "domain", type = "domain", required = true }
]

[[capability.provider]]
binary = "subfinder"

[[capability.provider.operation]]
name = "Passive Enumeration"
args = ["-d", "{domain}", "-silent"]
output = "lines"
network = true
```

## Input Tokens

| Token | Meaning |
|:---|:---|
| `{key}` | Replaced with validated user input. |
| `{artifacts}` | Resolved artifact directory path. |
| `{wl:path}` | Resolved to configured wordlists directory (`E84N_WORDLISTS_DIR`). |

## Planning Rules

- Required inputs must be present.
- Unknown placeholders fail planning.
- Wordlist tokens fail if the file is missing.
- Commands are built as argv arrays (no shell interpolation).

## Counts (Current)

| Metric | Value |
|:---:|:---:|
| Phases | 11 |
| Capabilities | 241 |
| Provider binaries (catalog refs) | 403 (unique, approximate by catalog) |

## v2.0.0+ Addendum
See `blueprints/00-overview.md` and `blueprints/13-24` for the authoritative target architecture (multi-tenant dossier graph, orchestrator, egress/C2/AI, deployment, CI/DR). This file remains v1.5.0 baseline evidence.
