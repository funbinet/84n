# Phase Script Re-engineering Contract

This document is the shared contract for improving the eleven phase scripts
under `scripts/phases/`. It exists so the engine parser modules and the scripts
move in the same direction without corrupting the v2 core.

## 1. Current problems observed in v1.5.0

1. **Single-command actions**: many operations run one tool command and return
   raw text. There is little deterministic chaining between discovery, parsing,
   filtering, and evidence writing.
2. **Weak parsers**: most operations declare `lines` output even when the tool
   can emit JSON, XML, or structured records. Parsing is left to loose regex
   heuristics in the engine.
3. **Wordlists are not sourced consistently**: scripts hardcode several
   `/usr/share/...` paths, while `deploy/wordlists.zip` is shipped and unpacked
   to `E84N_WORDLISTS_DIR`. Some actions silently fall back to tiny inline lists.
4. **Manifest and runtime drift**: action metadata, declared inputs, actual CLI
   arguments, and output contracts can diverge.
5. **No structured result envelope**: success/failure, partial results, command
   trace, and produced artifacts are not emitted in one machine-readable record.
6. **Unsafe shell composition**: some commands are assembled through shell
   strings where argv-only execution is possible.
7. **Timeout and retry classes are inconsistent**: actions lack explicit
   deterministic retryability and timeout rationale.

## 2. Target script contract (schema 4)

Every phase script must support three modes with the same exit semantics:

### 2.1 Manifest mode

```bash
python3 scripts/phases/<phase>/<phase>.py --manifest
```

Emits JSON matching `schemas/phase-manifest.schema.json`.

Required top-level fields:

- `schema`: `4`
- `phase`: `{id, name, order}`
- `capabilities`: list of capabilities, each with operations
- `parsers`: list of parser identifiers used by this phase
- `wordlists`: map of logical wordlist name to relative unpacked path or inline fallback name
- `engine_min_version`: minimum 84n engine version

Each operation must declare:

- stable `index`, `name`, `binary`, `args`
- `runner`: `argv` or `script`
- `parser`: one of the registered parser identifiers, not a vague default
- `inputs`: typed inputs with required/default/help
- `requires_artifacts` and `provides`
- `out_file`: relative artifact contract path when the action provides evidence
- `post`: ordered post-processors
- `success_regex` and `failure_regex` where deterministic
- `timeout_class`: `short`, `normal`, `long`, or `crawl`
- `idempotent`, `depth`, `noise`
- `chain`: ordered multi-step pipeline description (may be empty only if the
  action is genuinely one atomic command)
- `wordlist_refs`: logical names used by the action
- `evidence_kind`: expected evidence type
- `risk` and `phase` metadata needed by policy and egress selection

### 2.2 Run mode

```bash
python3 scripts/phases/<phase>/<phase>.py --run \
  --capability <id> --action <name> --target <value> [--key value ...]
```

The script must:

1. Resolve inputs from CLI flags and environment aliases.
2. Resolve wordlists from `E84N_WORDLISTS_DIR` first, then manifest defaults,
   then a clearly reported generated fallback. It must never depend on
   `/usr/share/wordlists` being present.
3. Execute the action chain step by step. Each step records argv, exit code,
   start/end time, timeout, and whether the step is optional.
4. Stop a chain on required step failure unless the chain declares `continue_on_fail`.
5. Write raw evidence to the run directory and normalized output to `out_file`.
6. Print human-readable output to stdout and optionally write a machine-readable
   result envelope to `E84N_RESULT_PATH` or stderr last line.
7. Exit with deterministic codes: `0` success, `2` usage/manifest error,
   `3` missing provider, `4` action timeout, `5` parser/evidence failure, `6`
   target/scope error.

### 2.3 Result envelope mode

When `--json-result` is passed or `E84N_RESULT_PATH` is set, write:

```json
{
  "schema": "84n.phase.result.v1",
  "phase": "recon",
  "capability_id": "recon.live-host-probe",
  "action": "Probe Live Hosts",
  "target": "example.com",
  "status": "done",
  "exit_code": 0,
  "steps": [
    {"name": "resolve", "argv": ["..."], "exit_code": 0, "duration_ms": 12}
  ],
  "artifacts": [
    {"kind": "live_hosts", "path": "live.txt", "lines": 3, "sha256": "..."}
  ],
  "parsed": {
    "schema_version": "v1",
    "assets": [{"kind": "host", "key": "www.example.com", "attrs": {}}],
    "findings": [{"title": "...", "severity": "info", "detail": "...", "asset_ref": "..."}],
    "unparsed_count": 0
  },
  "errors": []
}
```

This envelope is the bridge between scripts and engine parser modules. The
engine stores it as `findings_raw`/`findings_norm` with schema version and
provenance. The engine never trusts script output blindly: it validates shape,
caps counts, and keeps raw evidence.

## 3. Parser module alignment

The engine parser layer must expose a registry keyed by parser identifier.
Scripts and engine share the same identifier list. Recommended parser families:

| Parser ID | Input shape | Normalized output |
|---|---|---|
| `nmap_xml` | nmap XML | hosts, ports, services, findings |
| `nmap_lines` | nmap text | hosts, ports, services |
| `httpx_json` | JSONL from httpx | urls, services, titles, tech |
| `httpx_lines` | httpx text | urls, hosts |
| `ffuf_json` | ffuf JSON | paths, status codes, sizes |
| `gobuster_lines` | gobuster text | paths |
| `nuclei_json` | nuclei JSONL | findings with severity and evidence |
| `subfinder_lines` | subfinder text | subdomains |
| `dnsx_json` | dnsx JSONL | resolutions, hosts |
| `masscan_json` | masscan JSON | hosts, ports |
| `sqlmap_lines` | sqlmap text | vulns, injection points |
| `nikto_lines` | nikto text | findings, urls |
| `whatweb_json` | whatweb JSON | services, technologies |
| `dig_lines` | dig text | resolutions, DNS records |
| `json_generic` | valid JSON | assets/findings if keys map |
| `lines_generic` | fallback lines | counted unparsed lines, not false findings |

Rules:

- `lines_generic` is a fallback, not the default for structured tools.
- Parser identifiers are additive; renaming is a breaking change and requires
  an ADR plus manifest update across all phases.
- Every phase blueprint must list the parser for each action.
- The engine parser must not drop raw evidence. Each finding keeps an
  `evidence_ref` pointing to the run artifact.

## 4. Chaining standard

An action chain is a list of steps with explicit responsibilities:

```json
{
  "name": "enumerate-web",
  "steps": [
    {"tool": "httpx", "role": "probe", "required": true, "out": "live.txt"},
    {"tool": "ffuf", "role": "discover", "required": true, "in": "live.txt", "out": "paths.json"},
    {"tool": "nuclei", "role": "verify", "required": false, "in": "paths.json", "out": "findings.jsonl"}
  ],
  "merge": "paths_and_findings"
}
```

Requirements:

- Downstream steps consume parsed or explicit artifact files from upstream
  steps, never shell-scraped screen output.
- Required failure stops the chain and marks the action partial or failed.
- Optional failure records an error but does not discard upstream evidence.
- Chain output is deterministic and sorted before writing.
- The action's manifest `provides` lists every artifact the chain can emit.
- The action's `requires_artifacts` gates it before execution.

## 5. Wordlist standard

- All wordlists resolve through `E84N_WORDLISTS_DIR` and the `{wl:<name>}` token
  or a manifest `wordlist_refs` entry.
- The deployment archive `deploy/wordlists.zip` is the source of shipped lists.
  Scripts must check the unpacked directory and report the exact path used.
- Hardcoded `/usr/share/...` is allowed only as a secondary fallback and must
  be visible in the result envelope.
- Inline fallback lists are allowed only when the action explicitly declares
  `fallback: inline` in the manifest and the result envelope records that the
  fallback was used.
- Wordlist names are stable logical identifiers, not machine-specific paths.

## 6. Migration order and safety

Do the script rewrite phase by phase, in this order:

1. Recon (pilot): establish schema 4 manifest, parser registry usage, chaining,
   and wordlist resolution.
2. Surface and vulnerability: structured parsers first; timeout classes.
3. Exploitation and payload: chain discovery and verification; keep lethal
   actions explicit and gated.
4. Escalation, credentials, lateral, persistence, wireless, ctf: apply the same
   contract, preserving existing capability and action IDs.

Safety rules while scripts are updated:

- Never modify or rename an existing capability or action ID without an ADR.
- Keep the current manifest readable by the engine during migration; schema 4
  adds fields and preserves schema 3 fields.
- The engine must accept both schema 3 and schema 4 manifests during v2.0.0 and
  v3.0.0.
- Every script update must pass Python syntax check and manifest validation.
- Every script update includes a fixture-based test of the result envelope and
  at least one parser mapping.
- Do not break artifact contract names used by existing blueprints; add new
  names and deprecate old ones with a ticket.

## 7. Definition of done for a rewritten phase script

- Manifest validates against `schemas/phase-manifest.schema.json`.
- Every action has an explicit parser, timeout class, wordlist policy if
  applicable, and chain or explicit atomic justification.
- No hardcoded `/usr/share` path is the first lookup.
- Result envelope validates against `schemas/phase-result.schema.json`.
- Action runs in a clean environment with only declared inputs and produces
  declared artifacts.
- Parser output matches normalized schema fixtures and produces no false
  findings from banner noise.
- Existing target/action IDs remain stable.
- Blueprint and audit matrix status are updated for that phase.

## 9. v4.0.0 advancement expansion (2027-01-02)
`docs/PHASE-SCRIPTS-ADVANCEMENT.md` is the authoritative schema 4 expansion of
this contract for v4.0.0. It adds:
- canonical schema 4 requirements for every operation (chains, parsers, output
  contracts, input bindings, wordlist refs, risk/noise/timeouts),
- result envelope and `outputs.json` output manifest requirements,
- saved output graph and filtered output-as-input dropdown semantics,
- per-phase advanced offensive methodology blueprints for all eleven phases,
- the one-script-at-a-time commit/push/approval workflow.

Legacy schema 1/3/6 manifests remain loadable by the engine during migration;
existing capability and action IDs must not be renamed or removed.
