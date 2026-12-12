# 84N v1.5.0 Implementation Plan - Reconnaissance Phase Fix (Corrected)

## Architecture Decision: Hybrid Catalog + External Scripts (One Script Per Capability, Many Functions)

**Keep the catalog** for metadata (ID, phase, risk, noise, provides, requires, inputs, post-processors, artifact contracts, UI action definitions).  
**Move all command logic to external scripts** - one script per capability, many functions per script.

Rationale:
- Catalog stays machine-readable for UI, planning, validation, artifact gates
- Scripts are human-editable, versionable, testable in isolation
- Runner already resolves `binary` to script files via `resolve_script_binary()`
- Hot-reload: edit script, save, UI picks up new functions on next capability load (no Rust rebuild)

## Original Recon Capabilities (32) - Restore All

From git history (commit 18b6ade^, before deep rewrite):

| Capability | Original Providers | Original Operations | Grouped Actions (Target) |
|------------|-------------------|---------------------|--------------------------|
| recon.scope-intake | bash (3) | 3 | 3: normalize_scope, wildcard_baseline, resolver_pool |
| recon.subdomain-discovery | subfinder (4), amass (3), assetfinder (2), findomain (2), dnsx (1), puredns (2), shuffledns (1), gobuster (1), sublist3r (1), crtndstry (1), dig (1) | 18 | 6: passive_enum, active_enum, recursive_enum, brute_force, permutation, ct_historical, resolution |
| recon.dns-mapping | dig (10) | 10 | 5: any_records, mx_records, txt_records, zone_transfer, soa_spf_ns_a_aaaa |
| recon.email-harvesting | theharvester (5) | 5 | 3: source_harvest (bing/crtsh/yahoo/baidu), all_source, targeted |
| recon.whois-intelligence | whois (3), dnsrecon (1), curl (1) | 5 | 3: registrant_lookup, iana_root, raw_no_recode, active_intel |
| recon.certificate-intel | tlsx (4), openssl (1) | 5 | 3: san_collection, expiry_audit, json_dump, tls_versions, cert_text |
| recon.asn-mapping | asnmap (1), whois (1), curl (1) | 3 | 2: asn_lookup, prefix_mapping |
| recon.cloud-storage | awscli (1), gsutil (1), az (1) | 3 | 2: bucket_enum, permission_audit |
| recon.username-discovery | sherlock (1), social-analyzer (1) | 2 | 2: username_enum, profile_correlation |
| recon.tech-fingerprint | whatweb (3), webanalyze (1), wafw00f (1) | 5 | 3: aggressive_fp, stealth_fp, wappalyzer_waf |
| recon.url-harvesting | katana (2), gospider (1), hakrawler (1) | 4 | 2: crawl_urls, endpoint_extract |
| recon.archive-mining | waybackurls (1), gau (1), gauplus (1) | 3 | 2: archive_urls, parameter_mine |
| recon.metadata-extraction | exiftool (1), metagoofil (1) | 2 | 2: extract_metadata, document_recon |
| recon.network-mapping | nmap (3), masscan (1), zmap (1) | 5 | 3: host_discovery, port_scan, service_enum |
| recon.osint-people | linkedin-scraper (1), github-scraper (1) | 2 | 2: linkedin_enum, github_enum |
| recon.infra-profiling | shodan (1), censys (1), fofa (1) | 3 | 2: infra_profile, exposure_map |
| recon.code-leakage | gitleaks (1), trufflehog (1), github-dorks (1) | 3 | 2: secret_scan, git_history |
| recon.ip-intelligence | ipinfo (1), abuseipdb (1), greynoise (1) | 3 | 2: ip_reputation, geo_asn |
| recon.banner-grabbing | nmap (1), nc (1), amap (1) | 3 | 2: banner_grab, version_detect |
| recon.js-analysis | linkfinder (1), jslinkfinder (1), subjs (1) | 3 | 2: js_url_harvest, endpoint_extract |
| recon.takeover | subzy (1), nuclei (1) | 2 | 2: takeover_check, cname_verify |
| recon.iot-exposure | nmap (1), shodan-iot (1) | 2 | 2: iot_scan, banner_enum |
| recon.darkweb-monitoring | ahmia (1), torch (1), haystack (1) | 3 | 2: darkweb_search, credential_leak |
| recon.port-discovery | naabu (1), nmap (1), masscan (1) | 3 | 2: fast_scan, comprehensive_scan |
| recon.service-fingerprint | nmap (1), amass (1) | 2 | 2: service_fp, version_fp |
| recon.git-exposure | gitleaks (1), git-dumper (1) | 2 | 2: git_leak, repo_dump |
| recon.snmp-smb-ldap | snmpwalk (1), enum4linux (1), ldapsearch (1) | 3 | 2: snmp_enum, smb_ldap_enum |
| recon.attack-surface-graph | custom python | 1 | 1: build_graph |
| recon.report | custom python | 1 | 1: render_report |
| recon.live-host-probe | httpx (2) | 2 | 2: probe_live, build_contract (EXIST) |
| recon.waf-cdn-detect | wafw00f (1), custom (1) | 2 | 2: waf_detect, origin_candidates (EXIST) |
| recon.content-discovery | ffuf (1) | 1 | 1: directory_discovery (EXIST) |
| recon.parameter-discovery | arjun (1) | 1 | 1: parameter_discovery (EXIST) |
| recon.api-discovery | ffuf (1) | 1 | 1: api_path_discovery (EXIST) |
| recon.vhost-discovery | ffuf (1) | 1 | 1: vhost_fuzz (EXIST) |
| recon.screenshot-capture | gowitness (1) | 1 | 1: screenshot_live (EXIST) |

Total: 32 capabilities, 3687 original operations -> target ~80-100 grouped actions

## Action Grouping Principle

Group by GOAL/ACTION TYPE, not by provider. Each action = one function in script.

Example: subdomain-discovery actions

| Action (Function) | Goal | Provider Commands Run |
|-------------------|------|----------------------|
| passive_enum | Passive enumeration from public sources | subfinder -d domain -silent, amass enum -passive -d domain -silent, assetfinder --subs-only domain, findomain -t domain -q, crtndstry -d domain, sublist3r -d domain -v |
| active_enum | Active enumeration with interaction | amass enum -d domain -active -silent, shuffledns -d domain -w wordlist -silent, subfinder -d domain -recursive -all -silent |
| recursive_enum | Deep recursive enumeration | subfinder -d domain -recursive -all -silent, amass enum -d domain -active -brute -w wordlist |
| brute_force | Wordlist-based brute force | dnsx -d domain -w wordlist -silent, puredns bruteforce wordlist domain, shuffledns -mode bruteforce -d domain -w wordlist, gobuster dns --domain domain -w wordlist -q |
| permutation | Altered/permutation enumeration | amass enum -d domain -brute -w wordlist, puredns mutate domain wordlist |
| ct_historical | Certificate transparency / historical | crtndstry -d domain, sublist3r -d domain -v, subfinder -d domain -all -json |
| resolution | DNS resolution / validation | dnsx -d domain -w wordlist -silent -resp-only, findomain -t domain -u output, dig domain NS |

Each function:
- Runs ALL provider commands for that goal
- If one provider missing/fails -> log failure, continue others
- Collect all stdout, merge, dedupe, write to single out_file
- Return exit code: 0 if at least one provider succeeded, 1 if all failed
- Write provider failure list to separate artifact: `{out_file}.provider_failures`

## Script Structure (Bash Template)

```bash
#!/usr/bin/env bash
# scripts/recon/subdomain_discovery.sh
# Capability: recon.subdomain-discovery
# Actions: passive_enum, active_enum, recursive_enum, brute_force, permutation, ct_historical, resolution

set -euo pipefail

ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
DOMAIN="${TARGET:-}"

mkdir -p "${ARTIFACTS_DIR}/recon_subdomain-discovery"

# Shared: run command, capture stdout, track failures
run_provider() {
    local provider_name="$1"
    local cmd="$2"
    local output_file="$3"
    echo "[${provider_name}] running: ${cmd}" >&2
    if eval "${cmd}" >> "${output_file}" 2>>"${output_file}.stderr"; then
        echo "[${provider_name}] OK" >&2
        return 0
    else
        local exit_code=$?
        echo "[${provider_name}] FAILED (exit ${exit_code})" >&2
        echo "${provider_name}" >> "${output_file}.provider_failures"
        return ${exit_code}
    fi
}

passive_enum() {
    local domain="${1:-${DOMAIN}}"
    local out_file="${ARTIFACTS_DIR}/recon_subdomain-discovery/passive_enum.txt"
    local fail_file="${out_file}.provider_failures"
    : > "${out_file}"; : > "${fail_file}"

    run_provider "subfinder" "subfinder -d '${domain}' -silent" "${out_file}"
    run_provider "amass" "amass enum -passive -d '${domain}' -silent" "${out_file}"
    run_provider "assetfinder" "assetfinder --subs-only '${domain}'" "${out_file}"
    run_provider "findomain" "findomain -t '${domain}' -q" "${out_file}"
    run_provider "crtndstry" "crtndstry -d '${domain}'" "${out_file}"
    run_provider "sublist3r" "sublist3r -d '${domain}' -v" "${out_file}"

    # Post-process: sort, uniq, scope filter
    if [[ -s "${out_file}" ]]; then
        sort -u "${out_file}" -o "${out_file}"
        # Scope filter if scope.txt exists
        if [[ -s "${SCOPE_FILE}" ]]; then
            grep -f "${SCOPE_FILE}" "${out_file}" > "${out_file}.scoped" && mv "${out_file}.scoped" "${out_file}"
        fi
    fi

    # Return 0 if any provider succeeded
    [[ -s "${out_file}" ]] && return 0 || return 1
}

active_enum() {
    local domain="${1:-${DOMAIN}}"
    local out_file="${ARTIFACTS_DIR}/recon_subdomain-discovery/active_enum.txt"
    local fail_file="${out_file}.provider_failures"
    : > "${out_file}"; : > "${fail_file}"

    run_provider "amass" "amass enum -d '${domain}' -active -silent" "${out_file}"
    run_provider "shuffledns" "shuffledns -d '${domain}' -w '${WL_SUBDOMAINS}' -silent" "${out_file}"
    run_provider "subfinder" "subfinder -d '${domain}' -recursive -all -silent" "${out_file}"

    [[ -s "${out_file}" ]] && sort -u "${out_file}" -o "${out_file}"
    [[ -s "${out_file}" ]] && return 0 || return 1
}

# ... other functions: recursive_enum, brute_force, permutation, ct_historical, resolution

# Dispatcher
ACTION="${1:-}"
case "${ACTION}" in
    passive_enum) shift; passive_enum "$@" ;;
    active_enum) shift; active_enum "$@" ;;
    recursive_enum) shift; recursive_enum "$@" ;;
    brute_force) shift; brute_force "$@" ;;
    permutation) shift; permutation "$@" ;;
    ct_historical) shift; ct_historical "$@" ;;
    resolution) shift; resolution "$@" ;;
    *) echo "Usage: $0 {passive_enum|active_enum|recursive_enum|brute_force|permutation|ct_historical|resolution} [domain]" >&2; exit 1 ;;
esac
```

## Script Structure (Python Template)

```python
#!/usr/bin/env python3
# scripts/recon/email_harvesting.py
# Capability: recon.email-harvesting
# Actions: source_harvest, all_source, targeted

import sys, os, subprocess, json
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

ARTIFACTS = Path(os.getenv("ARTIFACTS_DIR", "/data/artifacts"))
DOMAIN = os.getenv("TARGET", "")

def run_provider(name: str, cmd: list, outfile: Path) -> tuple[str, bool]:
    """Run provider command, append stdout to outfile, return (name, success)"""
    print(f"[{name}] running: {' '.join(cmd)}", file=sys.stderr)
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        outfile.write_text(outfile.read_text() + result.stdout + "\n" if outfile.exists() else result.stdout + "\n")
        if result.returncode == 0:
            print(f"[{name}] OK", file=sys.stderr)
            return (name, True)
        else:
            print(f"[{name}] FAILED (exit {result.returncode}): {result.stderr[:200]}", file=sys.stderr)
            (outfile.with_suffix(".provider_failures")).write_text(
                (outfile.with_suffix(".provider_failures").read_text() if outfile.with_suffix(".provider_failures").exists() else "") + name + "\n"
            )
            return (name, False)
    except Exception as e:
        print(f"[{name}] EXCEPTION: {e}", file=sys.stderr)
        return (name, False)

def source_harvest(domain: str) -> int:
    outfile = ARTIFACTS / "recon_email-harvesting" / "source_harvest.txt"
    outfile.parent.mkdir(parents=True, exist_ok=True)
    outfile.write_text("")
    fail_file = outfile.with_suffix(".provider_failures")
    fail_file.write_text("")

    providers = [
        ("theharvester_bing", ["theharvester", "-d", domain, "-b", "duckduckgo", "-l", "200"]),
        ("theharvester_crtsh", ["theharvester", "-d", domain, "-b", "crtsh", "-l", "200"]),
        ("theharvester_yahoo", ["theharvester", "-d", domain, "-b", "yahoo", "-l", "200"]),
        ("theharvester_baidu", ["theharvester", "-d", domain, "-b", "baidu", "-l", "200"]),
    ]

    with ThreadPoolExecutor(max_workers=4) as executor:
        futures = [executor.submit(run_provider, name, cmd, outfile) for name, cmd in providers]
        results = [f.result() for f in as_completed(futures)]

    success = any(ok for _, ok in results)
    if success:
        # Deduplicate
        lines = outfile.read_text().splitlines()
        outfile.write_text("\n".join(sorted(set(lines))) + "\n")
    return 0 if success else 1

def all_source(domain: str) -> int:
    outfile = ARTIFACTS / "recon_email-harvesting" / "all_source.txt"
    outfile.parent.mkdir(parents=True, exist_ok=True)
    cmd = ["theharvester", "-d", domain, "-b", "all", "-l", "200"]
    return run_provider("theharvester_all", cmd, outfile)[1] and 0 or 1

def targeted(domain: str, limit: str = "500") -> int:
    outfile = ARTIFACTS / "recon_email-harvesting" / "targeted.txt"
    outfile.parent.mkdir(parents=True, exist_ok=True)
    providers = [
        ("theharvester_linkedin", ["theharvester", "-d", domain, "-b", "linkedin", "-l", limit]),
        ("theharvester_github", ["theharvester", "-d", domain, "-b", "github", "-l", limit]),
        ("theharvester_twitter", ["theharvester", "-d", domain, "-b", "twitter", "-l", limit]),
    ]
    with ThreadPoolExecutor(max_workers=3) as executor:
        futures = [executor.submit(run_provider, name, cmd, outfile) for name, cmd in providers]
        results = [f.result() for f in as_completed(futures)]
    success = any(ok for _, ok in results)
    if success:
        lines = outfile.read_text().splitlines()
        outfile.write_text("\n".join(sorted(set(lines))) + "\n")
    return 0 if success else 1

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} {{source_harvest|all_source|targeted}} [domain] [limit]", file=sys.stderr)
        sys.exit(1)
    action = sys.argv[1]
    domain = sys.argv[2] if len(sys.argv) > 2 else DOMAIN
    if action == "source_harvest":
        sys.exit(source_harvest(domain))
    elif action == "all_source":
        sys.exit(all_source(domain))
    elif action == "targeted":
        limit = sys.argv[3] if len(sys.argv) > 3 else "500"
        sys.exit(targeted(domain, limit))
    else:
        print(f"Unknown action: {action}", file=sys.stderr)
        sys.exit(1)
```

## Catalog Operation Definition (After Wiring)

```toml
[[capability]]
id = 'recon.subdomain-discovery'
schema = 3
phase = 'recon'
label = 'SUBDOMAIN DISCOVERY'
summary = 'Passive, active, recursive, brute-force, permutation, CT/historical subdomain enumeration'
risk = 'R1'
noise = 'low'
mitre = ['T1595', 'T1590']
platforms = ['linux', 'android', 'windows']
privileges = ['none']
network = true
opsec_safe = true
inputs = [
  { key = 'domain', type = 'domain', required = true },
]
requires_artifacts = ['artifact:scope.txt']
provides = ['artifact:subs.txt', 'asset:domain']

[[capability.provider]]
binary = 'subdomain_discovery.sh'

[[capability.provider.operation]]
name = 'Passive Enumeration'
runner = 'script'
script = ''
args = ['passive_enum', '{domain}']
output = 'lines'
network = true
out_file = '{artifacts}/recon_subdomain-discovery/passive_enum.txt'
timeout_class = 'normal'
post = ['sort_unique', 'drop_out_of_scope', 'tag_provenance']
success_regex = '.+'
requires_artifacts = ['artifact:scope.txt']
provides = ['artifact:subs_passive.txt']

[[capability.provider.operation]]
name = 'Active Enumeration'
runner = 'script'
script = ''
args = ['active_enum', '{domain}']
output = 'lines'
network = true
out_file = '{artifacts}/recon_subdomain-discovery/active_enum.txt'
timeout_class = 'normal'
post = ['sort_unique', 'drop_out_of_scope', 'tag_provenance']
success_regex = '.+'
requires_artifacts = ['artifact:scope.txt']
provides = ['artifact:subs_active.txt']

[[capability.provider.operation]]
name = 'Recursive Enumeration'
runner = 'script'
script = ''
args = ['recursive_enum', '{domain}']
output = 'lines'
network = true
out_file = '{artifacts}/recon_subdomain-discovery/recursive_enum.txt'
timeout_class = 'long'
post = ['sort_unique', 'drop_out_of_scope', 'tag_provenance']
success_regex = '.+'
requires_artifacts = ['artifact:scope.txt']
provides = ['artifact:subs_recursive.txt']

[[capability.provider.operation]]
name = 'Brute Force'
runner = 'script'
script = ''
args = ['brute_force', '{domain}']
output = 'lines'
network = true
out_file = '{artifacts}/recon_subdomain-discovery/brute_force.txt'
timeout_class = 'long'
post = ['sort_unique', 'drop_out_of_scope', 'tag_provenance']
success_regex = '.+'
requires_artifacts = ['artifact:scope.txt']
provides = ['artifact:subs_brute.txt']

[[capability.provider.operation]]
name = 'Permutation'
runner = 'script'
script = ''
args = ['permutation', '{domain}']
output = 'lines'
network = true
out_file = '{artifacts}/recon_subdomain-discovery/permutation.txt'
timeout_class = 'long'
post = ['sort_unique', 'drop_out_of_scope', 'tag_provenance']
success_regex = '.+'
requires_artifacts = ['artifact:scope.txt']
provides = ['artifact:subs_permutation.txt']

[[capability.provider.operation]]
name = 'CT Historical'
runner = 'script'
script = ''
args = ['ct_historical', '{domain}']
output = 'lines'
network = true
out_file = '{artifacts}/recon_subdomain-discovery/ct_historical.txt'
timeout_class = 'normal'
post = ['sort_unique', 'drop_out_of_scope', 'tag_provenance']
success_regex = '.+'
requires_artifacts = ['artifact:scope.txt']
provides = ['artifact:subs_ct.txt']

[[capability.provider.operation]]
name = 'Resolution'
runner = 'script'
script = ''
args = ['resolution', '{domain}']
output = 'lines'
network = true
out_file = '{artifacts}/recon_subdomain-discovery/resolution.txt'
timeout_class = 'short'
post = ['sort_unique']
success_regex = '.+'
requires_artifacts = ['artifact:scope.txt']
provides = ['artifact:subs_resolved.txt']
```

## Phase Hierarchy (Dependency Order)

### Phase 0: Output Processing Foundation (DO FIRST)

All scripts depend on parsers/post-processors/taxonomy. Fix foundation before building scripts.

1. **Extend parser registry** (`parser.rs`)
   - Tool-specific parsers: httpx, naabu, nuclei, subfinder, amass, dnsx, findomain, assetfinder, shuffledns, puredns, gobuster, masscan, nmap, whatweb, webanalyze, wafw00f, tlsx, openssl, theharvester, sherlock, katana, gospider, waybackurls, gau, exiftool, gitleaks, trufflehog, subzy, gowitness, ffuf, arjun, crtndstry, sublist3r, dig, whois, dnsrecon, asnmap, awscli, gsutil, az, curl, jq
   - Each returns ParseOutcome with typed assets/findings

2. **Expand asset kinds & finding taxonomy** (`model.rs`)
   - Asset kinds: url, domain, subdomain, ip, cidr, asn, port, service, email, cve, cert, san, tech, framework, cms, waf, cdn, bucket, container, api_endpoint, parameter, vhost, redirect, javascript, secret, credential, hostname, nameserver, mx_record, txt_record, soa_record, ipv6, cname, ns_record, spf_record, dmarc_record
   - Finding categories: exposure, misconfig, vuln, info_leak, takeover, credential_leak, wildcard_dns, expired_cert, weak_cipher, open_port, default_cred, debug_endpoint
   - Severity enum: critical, high, medium, low, info
   - MITRE ATT&CK tags on findings

3. **Enhance post-processors** (`post.rs`)
   - Implement `jq` (jq filter on JSON lines)
   - Implement `merge_json` (merge JSONL files by key)
   - Implement `score` (asset scoring based on source/confidence)
   - Add `extract_cidr`, `extract_asn`, `extract_tech`, `extract_emails`, `extract_secrets` processors
   - `tag_provenance` must include provider name per line

4. **Upgrade harvest / processed output** (`harvest.rs`)
   - `build_processed_text` generates structured markdown: Summary, Findings (by severity/category), Assets (by kind), Provider Results (success/fail per provider), Processed Output, Flag Candidates, Artifacts Written
   - Include raw evidence references (artifact paths)
   - Single final file per action run

5. **Add fixture tests for each tool parser** (`tests/fixtures/recon/`)
   - Input/expected pairs for each tool
   - Golden file tests in `post.rs` for new processors

Validation: `cargo test -p e84n-core --lib` passes. Sample raw output from each tool parses to expected assets/findings.

### Phase 1: Script Scaffold + Catalog Wiring

1. Create `scripts/recon/` directory
2. For each of 32 recon capabilities:
   - Write script file with ALL action functions + dispatcher
   - Use original operations as reference (git show 18b6ade^:engine/catalog/capabilities.toml)
   - Functions run ALL provider commands for that goal
   - Functions write to exact `out_file` paths declared in catalog
   - Functions respect `requires_artifacts` - read from artifacts dir
   - Functions produce output consumable by Phase 0 parsers
   - Track provider failures in `{out_file}.provider_failures`
3. Update `capabilities.toml`:
   - Set `binary = "recon/<script_name>.sh"` (or `.py`)
   - Keep `runner = "script"`, `script = ""`
   - Set `args = ["<action_name>", ...]` per operation
   - Populate `post` arrays with relevant processors
   - Ensure `provides` / `requires_artifacts` match script outputs
   - Each operation = one grouped action (not one provider)
4. Verify `resolve_script_binary()` finds scripts

Validation:
- `python3 scripts/check-recon-catalog.py` passes
- `cargo test -p e84n-core --lib` passes
- Each capability has at least one operation that produces non-empty output in smoke test

### Phase 2: Per-Capability Implementation (Iterate)

Order (dependency-aware):
1. `scope_intake.sh` (3 actions) - no deps
2. `subdomain_discovery.sh` (7 actions) - requires scope.txt
3. `dns_mapping.sh` (5 actions) - requires scope.txt/subs.txt
4. `live_host_probe.sh` (2 actions) - exists, verify
5. `waf_cdn_detect.sh` (2 actions) - exists, verify
6. `content_discovery.sh` (1 action) - exists, verify
7. `parameter_discovery.sh` (1 action) - exists, verify
8. `api_discovery.sh` (1 action) - exists, verify
9. `vhost_discovery.sh` (1 action) - exists, verify
10. `screenshot_capture.sh` (1 action) - exists, verify
11. Remaining 22 capabilities in any order

Per capability:
- Implement all action functions
- Test each function manually: `./scripts/recon/xxx.sh action_name [args]`
- Run via API: `POST /api/v1/runs` with capability_id + operation_index
- Verify: artifacts written, parsed assets/findings non-empty, processed output structured
- Fix parser/post-processor gaps discovered during testing

### Phase 3: UI Action Selector + Live Provider Status

1. `CapabilityWorkspace.tsx`: Show all operations as action chips (already exists)
2. When user clicks action chip: set `opIndex`, load that operation's inputs
3. Execute button runs selected operation (works after Phase 1)
4. Add live provider status panel during run:
   - Subscribe to `RunEvent::Stdout` events
   - Parse provider success/fail lines from stdout
   - Display real-time: Provider | Status | Output Lines
5. Output panel shows processed markdown + provider failure list
6. Artifacts panel shows `{out_file}.provider_failures` if exists

### Phase 4: Hot-Reload Support

1. UI: Add "Reload Capability" button that re-fetches capability definition
2. Runner: No changes needed - scripts read from disk on each exec
3. Catalog: No changes needed - action definitions static, script logic dynamic

## Concurrency & Resource Management

- **Runner level**: Each run = separate process tree (already isolated via `process_group(0)` and unique run_dir)
- **Script level**: Functions use `flock` on artifact files if shared writes possible
- **Tool level**: Scripts pass `--rate-limit`, `--concurrency` flags to tools (naabu, httpx, ffuf, dnsx, amass, masscan)
- **Provider level**: Use `ThreadPoolExecutor` (Python) or background jobs + wait (Bash) for parallel provider execution within an action
- **System level**: `E84N_MAX_CONCURRENT_RUNS` env var limits JobManager spawns

## Language Selection Rules

| Use Bash When | Use Python When |
|---------------|-----------------|
| Pure tool orchestration (nmap, ffuf, httpx, dnsx, naabu, masscan, gowitness, dig, whois, openssl, subfinder, amass, assetfinder, findomain, shuffledns, puredns, gobuster, sublist3r, crtndstry, katana, gospider, waybackurls, gau, exiftool, gitleaks, trufflehog, subzy, gowitness) | Complex parsing (JSON, XML, HTML, RDAP, CT logs, certificate parsing) |
| Simple text transform (tr, sed, awk, sort, uniq, tee, grep) | Multiple API sources with rate limiting / auth |
| Pipeline chaining with pipes | Data correlation, graph building, scoring |
| Wrapper around single binary | Structured output generation (JSON, CSV, Markdown) |
| File I/O with globs, find | Crypto, encoding, hashing, JWT, certificate parsing |
| Background job control (`&`, `wait`) | ThreadPoolExecutor for parallel provider runs |

**No Rust scripts.** Runner is Rust. Scripts are spawned processes. Adding Rust scripts adds compilation step, defeats hot-edit benefit.

## Validation Checklist (v1.5.0 Complete)

- [ ] Phase 0: All parsers, taxonomy, post-processors, harvest working (tests pass)
- [ ] Phase 1: All 32 recon scripts created, catalog wired, check-recon-catalog passes
- [ ] Phase 2: Each capability tested - at least one action produces assets/findings/meaningful output
- [ ] Phase 3: UI shows all actions, runs selected action, live provider status works
- [ ] Phase 4: Hot-reload works - edit script, save, reload capability, new action appears
- [ ] Smoke test: `bash scripts/smoke-recon.sh` passes end-to-end
- [ ] No empty scripts, no "exit 0 with zero output" runs
- [ ] Concurrent runs work (multiple capabilities, multiple actions simultaneously)
- [ ] Stop button kills process tree instantly
- [ ] Artifact gates work with actionable errors
- [ ] Provider failure tracking works - failed providers listed, successful output preserved
- [ ] Each action runs ALL its providers, not just one

## Non-Goals for v1.5.0

- PDF report generation (templates later)
- Cross-capability pipeline runner
- WebSocket auth / multi-tenancy
- Distributed runner / remote agents
- ML-based finding classification