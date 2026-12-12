# 84N Reconnaissance Phase v1.5.0  -  Current State Analysis & Improvement Proposal

**Date:** 2026-12-11  
**Version:** 1.5.0 (post-recon-v1.5.0 commits)  
**Status:** CRITICAL ISSUES IDENTIFIED  -  Requires immediate redesign

---

## Executive Summary

The reconnaissance phase has been **fundamentally broken** by the v1.5.0 "deep rewrite" commits. While the catalog structure *appears* to have 255 capabilities with 3,377 total operations, **all recon capabilities have empty script bodies**  -  meaning operations execute empty bash scripts that produce no output. The user sees only a single "Bash" action per capability because the runner falls back to `bash -euo pipefail` with an empty script body.

**Root cause:** Commit `b8241f1` ("recon v1.5.0 deep rewrite: convert remaining argv recon ops to script") converted inline `argv` operations to `runner=script` but **did not populate the `script` field** for most operations. The external script files referenced by `binary` field also don't exist in `scripts/`.

---

## 1. BEFORE vs AFTER Mapping

### 1.1 Original Design (Pre-v1.5.0 / argv-style)

Each capability had multiple operations with explicit `args` arrays:

```toml
# Example: recon.scope-intake (original)
[[capability.provider.operation]]
name = "Normalize Scope"
runner = "argv"
binary = "bash"
args = ["-c", "echo {target} | tr '[:upper:]' '[:lower:]' | tee {artifacts}/scope.txt"]
out_file = "{artifacts}/scope.txt"
post = ["lowercase", "sort_unique"]
success_regex = ".+"

[[capability.provider.operation]]
name = "Wildcard Baseline"
runner = "argv"
binary = "bash"
args = ["-c", "dnsx -l {artifacts}/scope.txt -wildcard -o {artifacts}/wildcard_ips.txt"]
```

**Characteristics:**
- Multiple discrete operations per capability (3-17 ops)
- Each operation = single command/tool invocation
- Explicit `args` with template substitution
- Clear separation of concerns per action

### 1.2 Current State (Post-v1.5.0 / script-style  -  BROKEN)

```toml
# Example: recon.scope-intake (current)
[[capability.provider.operation]]
name = "Normalize Scope"
runner = "script"
script = ""              # ← EMPTY!
args = []
binary = ""              # ← NOT SET (N/A)
out_file = "{artifacts}/scope.txt"
post = ["lowercase", "sort_unique"]

[[capability.provider.operation]]
name = "Wildcard Baseline"
runner = "script"
script = ""              # ← EMPTY!
args = []
binary = ""              # ← NOT SET
out_file = "{artifacts}/wildcard_ips.txt"
post = ["sort_unique"]
```

**Characteristics:**
- Operations exist in catalog (3 ops for scope-intake)
- **ALL `script` fields are empty strings**
- **`binary` field mostly empty** (only `recon.live-host-probe` and `recon.waf-cdn-detect` have `binary = "bash"`)
- No external script files in `scripts/` directory
- Runner executes: `bash -euo pipefail /tmp/run_xxx/op.sh` where `op.sh` contains only `#!/usr/bin/env bash\nset -euo pipefail\n\n`

### 1.3 What Was Actually Converted (Partial Success)

Only **2 capabilities** got proper inline scripts in commit `b8241f1`:

| Capability | Operations with Inline Scripts |
|------------|-------------------------------|
| `recon.live-host-probe` | "Probe Live Hosts", "Build Live Contract" |
| `recon.waf-cdn-detect` | "WAF Detect", "Origin Candidates" |
| `recon.content-discovery` | "Directory Discovery" |
| `recon.parameter-discovery` | "Parameter Discovery" |
| `recon.api-discovery` | "API Path Discovery" |
| `recon.vhost-discovery` | "VHost Fuzz" |
| `recon.screenshot-capture` | "Screenshot Live Hosts" |

**All other 20+ recon capabilities have empty scripts.**

---

## 2. File-by-File Change Analysis

### 2.1 Core Catalog Changes

| File | Key Changes | Impact |
|------|-------------|--------|
| `engine/catalog/capabilities.toml` | 91 lines changed in `b8241f1`; 1,633 deletions in `6fe529f` | Converted argv→script but left `script=""` empty for most ops |
| `engine/crates/e84n-core/src/runner.rs` | Added script execution logic, process-group kill, cancel support | Runner now supports script mode but scripts are empty |
| `engine/crates/e84n-core/src/artifact.rs` | Auto-materialization of `live.txt` from `httpx.json` | Gate errors now actionable but ops still produce no output |
| `engine/crates/e84n-api/src/jobs.rs` | Added `cancel_run()` with oneshot channel | Stop button works but stops empty operations |

### 2.2 UI Changes (Recent Commits)

| Commit | File | Change |
|--------|------|--------|
| `35dc3d6` | `ui/src/screens/CapabilityWorkspace.tsx` | Removed `running` gate → concurrent runs enabled; added stop button |
| `f7f7943` | `ui/src/screens/CapabilityWorkspace.tsx` | Artifacts panel: copy icons, path-only display, icon-only title buttons |
| `f7f7943` | `ui/src/styles/global.css` | Custom themed scrollbars, output editor theme, report preview fix |

### 2.3 Missing Script Files

**Expected in `scripts/` but absent:**
```
normalize_scope.sh          # recon.scope-intake Op 0
wildcard_baseline.sh        # recon.scope-intake Op 1
resolver_pool.sh            # recon.scope-intake Op 2
passive_sources.sh          # recon.subdomain-discovery Op 0
active_brute.sh             # recon.subdomain-discovery Op 1
confirm_merge.sh            # recon.subdomain-discovery Op 2
dns_records.sh              # recon.dns-mapping Op 0
axfr_attempt.sh             # recon.dns-mapping Op 1
structured_dns_json.sh      # recon.dns-mapping Op 2
... (20+ more)
```

---

## 3. Current Execution Flow (Why It Fails)

```
User clicks EXECUTE on recon.scope-intake → "Normalize Scope"
    ↓
API: POST /api/v1/runs { capability_id, operation_index: 0, inputs }
    ↓
JobManager.start_run()
    → dispatch.plan_operation()
        → artifact.check_required_artifacts()  // passes (no requires)
        → builds ExecutionPlan { runner: "script", script: "", binary: "", args: [] }
    ↓
Runner.run_plan_with_events()
    → plan.runner == "script"
    → script_body = "#!/usr/bin/env bash\nset -euo pipefail\n\n"  // EMPTY!
    → writes to /tmp/run_xxx/op.sh
    → executes: bash -euo pipefail /tmp/run_xxx/op.sh
    → stdout = "" (empty)
    → post-processors run on empty input
    → parser.parse("lines", "") → ParseOutcome { assets: [], findings: [], unparsed: 0 }
    → out_file written with "empty_reason: empty output..."
    → status = "ok" (exit_code 0)
    → UI shows "EXIT CODE 0" but OUTPUT panel empty, ARTIFACTS shows only empty_reason file
```

**Result:** Every operation "succeeds" (exit 0) but produces **zero assets, zero findings, zero meaningful output**.

---

## 4. Output Processing Pipeline Analysis

### 4.1 Current Pipeline (Working but Useless)

```
Raw stdout/stderr
    ↓
post::apply_processors()  // lowercase, sort_unique, drop_out_of_scope, tag_provenance, unfurl
    ↓
Banner/noise stripping (is_banner_noise_line)
    ↓
parser.parse()  // json, jsonl, nmap, lines
    ↓
normalize.normalize()  // dedupe assets/findings
    ↓
harvest.build_processed_text()  // markdown report
    ↓
Artifacts: raw/stdout.txt, raw/stderr.txt, processed.txt, processed.json, proof.txt
```

### 4.2 What's Missing / Broken

| Gap | Impact |
|-----|--------|
| **No real tool output** | Scripts empty → nothing to parse |
| **No structured parsers for key tools** | `naabu`, `massdns`, `dnsx`, `subfinder`, `amass`, `httpx` JSON not fully handled |
| **Asset classification limited** | Only url/ip/domain/email/cve/port  -  no CIDR, ASN, tech stack, vuln types |
| **Finding taxonomy weak** | Only nuclei-style findings; no CVE, misconfig, exposure categories |
| **No cross-operation correlation** | Each op runs in isolation; no pipeline state sharing |
| **Report generation basic** | Markdown only; no HTML/PDF, no executive summary |

### 4.3 Post-Processors Available (Good Foundation)

```rust
KNOWN_POST_PROCESSORS = [
    "lowercase", "strip_scheme", "dedupe", "drop_wildcard",
    "drop_out_of_scope", "keep_status", "tag_provenance",
    "unfurl", "jq", "merge_json", "score", "sort_unique", "truncate_lines"
]
```

**But:** Most ops have `post = []`  -  processors not being used!

---

## 5. Proposed Design: Single Script Per Capability with Function-Based Actions

### 5.1 Core Concept

**One bash script per capability** containing **multiple functions**  -  each function = one action/operation.

```bash
#!/usr/bin/env bash
# scripts/recon/scope_intake.sh
# Capability: recon.scope-intake
# Actions: normalize_scope, wildcard_baseline, resolver_pool

set -euo pipefail

# Shared configuration
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"

normalize_scope() {
    local target="${1:-${TARGET}}"
    echo "${target}" | tr '[:upper:]' '[:lower:]' | tee "${SCOPE_FILE}"
}

wildcard_baseline() {
    local scope_file="${1:-${SCOPE_FILE}}"
    if command -v dnsx >/dev/null 2>&1; then
        dnsx -l "${scope_file}" -wildcard -o "${ARTIFACTS_DIR}/wildcard_ips.txt" 2>/dev/null || true
    fi
    [[ -s "${ARTIFACTS_DIR}/wildcard_ips.txt" ]] || echo '[]' > "${ARTIFACTS_DIR}/wildcard_ips.txt"
}

resolver_pool() {
    # Generate/use resolver list
    echo "1.1.1.1
8.8.8.8
9.9.9.9" > "${ARTIFACTS_DIR}/resolvers.txt"
}

# Dispatcher
ACTION="${1:-}"
case "${ACTION}" in
    normalize_scope) shift; normalize_scope "$@" ;;
    wildcard_baseline) shift; wildcard_baseline "$@" ;;
    resolver_pool) shift; resolver_pool "$@" ;;
    *) echo "Usage: $0 {normalize_scope|wildcard_baseline|resolver_pool} [args...]"; exit 1 ;;
esac
```

### 5.2 Catalog Integration

```toml
[[capability]]
id = 'recon.scope-intake'
# ... metadata ...

[[capability.provider]]
binary = 'scope_intake.sh'  # ← references script file

[[capability.provider.operation]]
name = 'Normalize Scope'
runner = 'script'
script = ''  # Empty  -  resolved via binary
args = ['normalize_scope', '{target}']  # Action + args
out_file = '{artifacts}/scope.txt'
provides = ['artifact:scope.txt']
post = ['lowercase', 'sort_unique']

[[capability.provider.operation]]
name = 'Wildcard Baseline'
runner = 'script'
script = ''
args = ['wildcard_baseline']
out_file = '{artifacts}/wildcard_ips.txt'
requires_artifacts = ['artifact:scope.txt']
provides = ['artifact:wildcard_ips.txt']
post = ['sort_unique']
```

### 5.3 Runner Resolution Logic (Already Exists)

```rust
fn resolve_script_binary(name: &str) -> Option<PathBuf> {
    let is_script = name.ends_with(".py") || name.ends_with(".sh") || name.ends_with(".rb") || name.ends_with(".pl");
    if !is_script { return None; }
    for base in [E84N_SCRIPTS_DIR, "./scripts", "scripts", "/app/scripts"] {
        let p = PathBuf::from(base).join(name);
        if p.exists() { return Some(canonicalize(p)?); }
    }
    None
}
```

**This already works!** Just need to:
1. Create `scripts/recon/scope_intake.sh` (and others)
2. Set `binary = "recon/scope_intake.sh"` in catalog
3. Keep `script = ""` and pass action via `args = ["action_name", ...]`

### 5.4 Benefits of This Approach

| Benefit | Description |
|---------|-------------|
| **Single script per capability** | Easy maintenance, shared helpers, common setup |
| **Multiple actions preserved** | Each function = one UI action; user selects specific action |
| **Performance** | One script load, shared connections/caches (e.g., resolver pool reused) |
| **Language flexibility** | Can use Python for complex parsing, Bash for tool orchestration |
| **Testable** | Functions can be unit tested independently |
| **Artifact contracts explicit** | Each function writes known output files |

---

## 6. Output Processing Improvements Needed

### 6.1 Enhanced Parser Registry

```rust
// parser.rs  -  add tool-specific parsers
pub fn parse(parser: &str, raw: &str, tool_hint: Option<&str>) -> ParseOutcome {
    match (parser, tool_hint) {
        ("json", Some("httpx")) => parse_httpx_json(raw),
        ("json", Some("naabu")) => parse_naabu_json(raw),
        ("json", Some("nuclei")) => parse_nuclei_json(raw),
        ("json", Some("subfinder")) => parse_subfinder_json(raw),
        ("json", Some("dnsx")) => parse_dnsx_json(raw),
        ("json", Some("amass")) => parse_amass_json(raw),
        _ => parse_generic(parser, raw),
    }
}
```

### 6.2 Expanded Asset Kinds

```rust
// model.rs  -  extend ParsedAsset kinds
pub const ASSET_KINDS: &[&str] = &[
    "url", "domain", "subdomain", "ip", "cidr", "asn",
    "port", "service", "email", "cve", "cert", "san",
    "tech", "framework", "cms", "waf", "cdn",
    "bucket", "container", "api_endpoint", "parameter",
    "vhost", "redirect", "javascript", "secret", "credential"
];
```

### 6.3 Finding Taxonomy

```rust
// Structured findings with MITRE ATT&CK mapping
pub struct ParsedFinding {
    pub title: String,
    pub detail: String,
    pub severity: Severity,  // critical, high, medium, low, info
    pub confidence: f32,
    pub category: FindingCategory,  // exposure, misconfig, vuln, info_leak, takeover
    pub mitre: Vec<String>,
    pub references: Vec<String>,
    pub evidence: String,  // raw snippet
    pub asset_ref: Option<String>,  // link to ParsedAsset
}
```

### 6.4 Processed Output Format (Markdown + Structured)

```markdown
# 84N RUN OUTPUT  -  recon.subdomain-discovery → Passive Sources

## Command
scope_intake.sh passive_sources example.com

## Summary
- Assets discovered: 247
- Findings: 3
- Duration: 12.4s
- Status: OK

## Findings
- [MEDIUM] Wildcard DNS detected on *.example.com
  - Detail: 1,847 subdomains resolve to same IP (wildcard)
  - MITRE: T1590.005
  - Evidence: wildcard_ips.txt: 45.77.123.45

- [LOW] Subdomain takeover candidate: dev.example.com
  - Detail: CNAME points to unclaimed GitHub Pages
  - MITRE: T1583.001

## Assets (by type)
### subdomain (156)
- api.example.com
- dev.example.com
- staging.example.com
...

### ip (23)
- 45.77.123.45 (wildcard)
- 104.21.12.34 (Cloudflare)

### cidr (2)
- 45.77.120.0/21 (Linode)
...

## Processed Output
- api.example.com
- dev.example.com
- staging.example.com
...

## Flag Candidates
- FLAG{subdomain_enum_complete}

## Artifacts Written
- artifacts/subs.txt (156 lines)
- artifacts/subs_raw.txt (1,203 lines)
- artifacts/wildcard_ips.txt
```

### 6.5 Cross-Operation Pipeline State

```toml
# Capability-level shared state
[capability.pipeline]
shared_artifacts = ["artifact:scope.txt", "artifact:resolvers.txt"]
execution_order = ["normalize_scope", "wildcard_baseline", "resolver_pool", "passive_sources", "active_brute", "confirm_merge"]
```

---

## 7. Implementation Plan

### Phase 1: Fix Critical Breakage (IMMEDIATE)

| Task | File | Effort |
|------|------|--------|
| Create `scripts/recon/scope_intake.sh` with 3 functions | New file | 1 hr |
| Create `scripts/recon/subdomain_discovery.sh` with 3 functions | New file | 2 hr |
| Create `scripts/recon/dns_mapping.sh` with 3 functions | New file | 1 hr |
| Create scripts for remaining 17 recon capabilities | 17 files | 1-2 hrs each |
| Update `capabilities.toml`: set `binary = "recon/xxx.sh"` for each | `capabilities.toml` | 30 min |
| Verify all ops produce output via smoke test | `scripts/smoke-recon.sh` | 15 min |

### Phase 2: Output Processing Enhancement (WEEK 1)

| Task | File | Effort |
|------|------|--------|
| Add tool-specific parsers (httpx, naabu, nuclei, subfinder, dnsx, amass) | `parser.rs` | 4 hrs |
| Expand `ASSET_KINDS` and `FindingCategory` | `model.rs` | 1 hr |
| Enhance `harvest.build_processed_text()` with structured sections | `harvest.rs` | 2 hrs |
| Add `jq` post-processor for structured JSON manipulation | `post.rs` | 2 hrs |
| Add fixture tests for each tool parser | `tests/fixtures/recon/` | 2 hrs |

### Phase 3: Pipeline & UX (WEEK 2)

| Task | File | Effort |
|------|------|--------|
| Capability-level pipeline config in catalog | `capabilities.toml` | 1 hr |
| UI: Show action selector per capability (not just single op) | `CapabilityWorkspace.tsx` | 3 hrs |
| UI: Real-time parsed assets/findings panel during run | `CapabilityWorkspace.tsx` | 2 hrs |
| Report generation: HTML + Markdown templates | `harvest.rs` + templates | 4 hrs |
| Artifact correlation view (graph) | New UI component | 4 hrs |

---

## 8. Decision Matrix: Bash vs Python for Scripts

| Capability | Recommended Language | Rationale |
|------------|---------------------|-----------|
| `recon.scope-intake` | **Bash** | Simple text manipulation, tee, tr |
| `recon.subdomain-discovery` | **Bash + Python** | Orchestration in Bash, parsing/merging in Python |
| `recon.dns-mapping` | **Bash** | Tool orchestration (dnsx, massdns) |
| `recon.email-harvesting` | **Python** | Complex regex, multiple API sources |
| `recon.whois-intelligence` | **Python** | RDAP/WHOIS parsing, rate limiting |
| `recon.certificate-intel` | **Python** | certstream, ctlogs, JSON parsing |
| `recon.asn-mapping` | **Bash** | whois/cidr tools |
| `recon.cloud-storage` | **Python** | AWS/GCP/Azure SDKs |
| `recon.username-discovery` | **Python** | Multiple API sources, rate limiting |
| `recon.tech-fingerprint` | **Bash + Python** | httpx/wappalyzer orchestration + parsing |
| `recon.url-harvesting` | **Bash** | katana/gospider orchestration |
| `recon.archive-mining` | **Python** | Wayback/CDX API, complex filtering |
| `recon.metadata-extraction` | **Python** | exiftool, pdf parsing |
| `recon.network-mapping` | **Bash** | nmap/masscan orchestration |
| `recon.osint-people` | **Python** | LinkedIn/GitHub APIs |
| `recon.infra-profiling` | **Python** | Shodan/Censys correlation |
| `recon.code-leakage` | **Bash** | gitleaks/trufflehog orchestration |
| `recon.ip-intelligence` | **Python** | Multiple IP intel APIs |
| `recon.banner-grabbing` | **Bash** | nmap/nc orchestration |
| `recon.js-analysis` | **Python** | JS parsing, AST analysis |
| `recon.takeover` | **Bash** | subzy/nuclei orchestration |
| `recon.iot-exposure` | **Bash** | nmap/iot-tools |
| `recon.darkweb-monitoring` | **Python** | Tor/API integration |
| `recon.port-discovery` | **Bash** | naabu/nmap |
| `recon.service-fingerprint` | **Bash** | nmap/nuclei |
| `recon.git-exposure` | **Bash** | gitleaks |
| `recon.snmp-smb-ldap` | **Bash** | nmap/scripts |
| `recon.attack-surface-graph` | **Python** | Graph building, NetworkX |
| `recon.report` | **Python** | Jinja2 templates, PDF via weasyprint |
| `recon.live-host-probe` | **Bash** (already done) | httpx orchestration |
| `recon.waf-cdn-detect` | **Bash** (already done) | wafw00f |
| `recon.content-discovery` | **Bash** (already done) | ffuf |
| `recon.parameter-discovery` | **Bash** (already done) | arjun |
| `recon.api-discovery` | **Bash** (already done) | ffuf |
| `recon.vhost-discovery` | **Bash** (already done) | ffuf |
| `recon.screenshot-capture` | **Bash** (already done) | gowitness |

**Rule:** Bash for tool orchestration (simple, fast, native); Python for parsing/transform/correlation (robust, typed, testable).

---

## 9. Current State Checklist

### What Works ✅
- [x] Catalog loads (255 capabilities)
- [x] Artifact gate with auto-materialization (`live.txt` from `httpx.json`)
- [x] Concurrent multi-run support (UI + backend)
- [x] Stop/cancel button with process-tree kill
- [x] Custom themed scrollbars
- [x] Artifacts panel with copy icons
- [x] Report preview/edit in Reports screen
- [x] Output editor with theme
- [x] Post-processor framework (12 processors)
- [x] Parser framework (json, jsonl, nmap, lines)
- [x] Normalize/dedupe
- [x] Harvest/processed text generation
- [x] Proof manifest with hashes
- [x] Resume/skip on existing out_file

### What's Broken ❌
- [x] **All recon operations have empty scripts** → zero output
- [x] **No external script files** in `scripts/recon/`
- [x] **Most ops have `post = []`** → processors unused
- [x] **No tool-specific parsers** for httpx, naabu, subfinder, etc.
- [x] **Asset kinds limited** (no CIDR, ASN, tech, vuln types)
- [x] **Finding taxonomy weak** (no categories, MITRE mapping)
- [x] **No cross-operation pipeline** in recon phase
- [x] **No real-time parsed output** in UI during run
- [x] **Report templates missing** (HTML/PDF)

---

## 10. Next Steps for Agent

1. **Read this document fully**  -  understand the gap between design intent and current reality
2. **Start Phase 1 immediately**  -  create script files for all recon capabilities
3. **Use the function-per-action pattern** in each script
4. **Set `binary = "recon/xxx.sh"`** in capabilities.toml
5. **Populate `post` arrays** for each operation with relevant processors
6. **Add tool-specific parsers** as scripts are created
7. **Validate with smoke test** after each capability
8. **Report progress**  -  which capabilities done, which blocked

The goal: **Every recon capability must have working scripts producing real, parsed, structured output**  -  not empty "success" runs.

---

*Document generated from git history analysis and codebase inspection.  
Commits analyzed: `b8241f1`, `6fe529f`, `35dc3d6`, `f7f7943`, `d0c72f5`, `196df81`, `de40d40`, `c33d674`, `c9cbe46`*