# 84N Phase 1 Recon Current State

Date: 2026-12-12
Scope: Recon phase (phase 1) implementation state after the 1.5 architecture changes.
This document replaces `docs/1-5-0-state.md` as the current working state reference.

## 1. What this version achieves

- Recon execution is script-backed.
  - Each recon capability maps to one script in `scripts/recon/`.
  - The catalog defines capability metadata, inputs, operations, output contract, and dispatch args.
  - The runner executes the script from disk (bash or python3) and passes action args.
- Actions are grouped by goal inside one capability script.
  - One action can run multiple provider commands.
  - Provider failures are isolated per command (`run_provider` records exit and continues).
- Raw and processed output are separated.
  - Raw per-run capture is stored by the engine (`data/runs/<run_id>/raw/stdout.txt`, `stderr.txt`).
  - Script actions also write segmented raw evidence (`*.raw`) and clean evidence files (`*.txt`/action output).
  - Engine writes processed output (`output.processed.txt/json`) and manifest.
- UI is wired to run lifecycle.
  - Capability workspace shows per-action input, execution log, provider status badges, output, artifacts, and run history.
  - Run detail shows processed/raw output and parsed assets/findings.
- Terminal popup was added (separate feature).
  - Frontend popup + `/api/v1/ws/terminal` backend PTY websocket.
  - Uses host shell context and sources host bashrc (with sudo-user home preference).

## 2. How to work on one capability (practical workflow)

### Files to touch

For capability `recon.<name>`:
- Script: `scripts/recon/<name>.sh` (or `.py`)
- Catalog: `engine/catalog/capabilities.toml` (capability/operation definitions)

### Edit only the script (no rebuild needed)

Use this when:
- fixing command flags for an existing action
- adding/removing/chaining provider commands inside an existing action
- changing parsing/cleanup inside the action
- changing artifact filenames produced by that action

Why no rebuild:
- Runner resolves and executes script files from disk on each run.
- Script changes take effect on next run.

### Edit catalog (no Rust rebuild needed, API reloads)

Use this when:
- adding a new action (new operation)
- renaming an action
- changing action args/input keys/defaults
- changing timeout/output/parser/out_file/provides/requires_artifacts
- changing which script binary an operation calls

Why no rebuild:
- API reloads catalog from file on capability/operations reads and run start.
- UI reload button refetches capability.

UI rebuild is only needed when you changed UI code.

### What updates automatically

- Script command logic: next run (automatic).
- Catalog action/input metadata: after API reload/read (automatic) and UI refresh/reopen capability (or reload button).
- Provider badges during execution: automatic if script prints `[provider] running/OK/FAILED`.
- Processed/raw run artifacts: automatic per run.

### What does NOT auto-update from script content

- Providers screen/list is built from catalog operation binaries (and resolved paths), not from commands inside scripts.
  - Adding a new tool inside a script does not add it to Providers screen.
  - To show a provider/binary in Providers screen, it must exist as an operation binary in catalog (or be represented by a script binary already in catalog).
- UI action list is built from catalog operations, not from script `case` branches.
  - Adding a function/case in script without adding catalog operation will not show a new action in UI.
- UI input fields are built from catalog inputs, not from script argument parsing.

## 3. Action and provider model (current contract)

### Catalog -> script dispatch

Typical pattern:
- `binary = 'recon/foo.sh'`
- `runner = 'script'`
- `args = ['action_name', '{target}']`

Runner executes:
- `bash scripts/recon/foo.sh action_name <resolved-target>`

### Script structure

Common shape:
- header (`# Capability`, `# Actions`)
- `run_provider()` helper
- arg helpers (`domain_arg`, `url_arg`, `target_arg`, `pick_wordlist` where needed)
- one function per action
- `case "$ACTION" in ... esac`

### run_provider contract

`run_provider <name> <clean_file> "<command>"`

It does:
- prints `[name] running` to stderr (UI/provider status)
- appends raw segment markers to `<clean_file>.raw`:
  - `### PROVIDER: <name>`
  - `### CMD: <command>`
  - command output
  - `### END PROVIDER: <name> (exit=...)`
- appends stdout to clean file (`<clean_file>`) when command produced output
- writes stderr sidecar to `<clean_file>.raw.stderr`
- prints `[name] OK` or `[name] FAILED (exit N)` to stderr
- records failed provider name in `<clean_file>.provider_failures`
- returns `0` (so one provider failure does not stop the whole action)

### Chaining commands

Inside one action, chain multiple `run_provider` calls:
- same provider/tool family can be called multiple times with different command focus
- different providers can be called in sequence
- action should merge/dedupe clean output and copy final artifact to canonical name

This is the supported way to make "one action = multiple commands/providers".

## 4. Output and processing pipeline (current)

### Runtime flow

1. Runner starts run and emits stage events (`prepare`, `execute`, `capture`, `harvest`, `complete/failed`).
2. Script runs and writes raw/clean action files.
3. Runner captures stdout/stderr to run raw files.
4. Runner parses/normalizes output and builds processed text/json.
5. Runner writes manifest and artifact paths.
6. UI renders live output/provider status and final processed output.

### Failure/output rules (important)

- No meaningful output => run marked failed (`No meaningful output produced`).
- Failed runs do not expose/publish action `out_file` as completed artifact.
- Raw run logs still exist for debugging (run raw stdout/stderr and run artifacts).

### Current parser/harvest behavior

- Parser supports JSON/JSONL/line parsing and tool-specific parsing (httpx, naabu, nuclei, nmap, etc.).
- Nmap normal output parsing was improved to capture ports/services/version/state and useful script details (including SSH hostkey and DNS/bind version lines).
- Harvest groups findings/assets and filters noise (banners/provider chatter/control-char junk).
- Evidence fallback is shown only when structured extraction is empty.

### Known processing limitations

- Many recon scripts still emit mostly unstructured text; parser quality depends on actual tool output format.
- Not every action has a dedicated structured parser and formatter yet.
- Some actions still produce shallow evidence because the command set is basic.
- For best processing, scripts should emit stable, clean, deduped lines (or JSON) with high-signal fields.

## 5. Recon scripts (current state by script)

### `_lib.sh`
- Shared helper draft (not the main execution path used by scripts right now).
- Scripts currently contain inline `run_provider` implementations.

### `api_discovery.sh` (recon.api-discovery)
- Actions: `api_path_discovery`
- Providers: kiterunner, ffuf_api, httpx_probe
- State: basic endpoint probing + wordlist fallback.
- Gap: no spec parsing (swagger/openapi), no status/code grouping, shallow normalization.

### `archive_mining.sh` (recon.archive-mining)
- Actions: `archive_urls`, `parameter_mine`
- Providers: gau, waybackurls, waymore, paramspider, grep/unfurl helpers
- State: basic URL collection and parameter extraction.
- Gap: weak dedupe by host/path/param, no classification by endpoint type.

### `asn_mapping.sh` (recon.asn-mapping)
- Actions: `asn_lookup`, `prefix_mapping`
- Providers: asnmap, bgpview, whois
- State: basic ASN/prefix lookups.
- Gap: no normalized ASN/CIDR table output.

### `banner_grabbing.sh` (recon.banner-grabbing)
- Actions: `banner_grab`, `version_detect`
- Providers: nmap, nc, curl, amap, whatweb
- State: basic banner/version probes.
- Gap: no service/version normalization and weak port targeting.

### `cert_intel.sh` (recon.certificate-intel)
- Actions: `san_collection`, `cert_metadata`, `expiry_audit`
- Providers: openssl, tlsx, crt.sh
- State: basic cert metadata/SAN/expiry extraction.
- Gap: cert chain/issuer timeline not normalized.

### `cloud_storage.sh` (recon.cloud-storage)
- Actions: `bucket_enum`, `permission_audit`
- Providers: cloud_enum, s3scanner, aws/gsutil/curl
- State: basic checks.
- Gap: needs safer, clearer permission classification and better target expansion.

### `code_leakage.sh` (recon.code-leakage)
- Actions: `secret_scan`, `git_history`
- Providers: gitleaks, trufflehog, semgrep
- State: basic secret scanning wrappers.
- Gap: noisy output; needs finding normalization (type/file/secret-location only).

### `content_discovery.sh` (recon.content-discovery)
- Actions: `directory_discovery`
- Providers: ffuf, feroxbuster, gobuster
- State: basic dir discovery with wordlist fallback.
- Gap: no calibration/filtering by response size/status patterns.

### `darkweb_monitoring.sh` (recon.darkweb-monitoring)
- Actions: `darkweb_search`, `credential_leak`
- Providers: onionsearch/ahmia/h8mail/leakcheck/dehashed hint
- State: shallow wrappers.
- Gap: source quality and result normalization are limited.

### `dns_mapping.sh` (recon.dns-mapping)
- Actions: `record_dump`, `mail_auth`, `zone_transfer`, `soa_ns`, `authoritative_trace`
- Providers: dig, dnsrecon, dnsx
- State: solid baseline coverage for DNS records and mail auth.
- Gap: output should be normalized into record-type sections and deduped RRsets.

### `git_exposure.sh` (recon.git-exposure)
- Actions: `git_leak`, `repo_dump`
- Providers: git-dumper, gitleaks, trufflehog
- State: basic exposure/dump checks.
- Gap: repo dump safety/size controls and better leak summary.

### `infra_profiling.sh` (recon.infra-profiling)
- Actions: `infra_profile`, `exposure_map`
- Providers: httpx, nmap, whatweb
- State: basic profile.
- Gap: needs structured infra summary (IPs/ports/services/tech/certs).

### `iot_exposure.sh` (recon.iot-exposure)
- Actions: `iot_scan`, `banner_enum`
- Providers: nmap, httpx, curl
- State: basic port/banner probes.
- Gap: device fingerprinting/classification is shallow.

### `ip_intelligence.sh` (recon.ip-intelligence)
- Actions: `ip_reputation`, `geo_asn`
- Providers: ipinfo, bgpview, whois, ip-api
- State: basic OSINT enrichment.
- Gap: normalize fields (ASN, org, country, ranges) into structured output.

### `js_analysis.sh` (recon.js-analysis)
- Actions: `js_url_harvest`, `endpoint_extract`
- Providers: katana, gospider, gau, linkfinder, secretfinder, jsleak
- State: basic JS URL/endpoint/secret extraction.
- Gap: noisy results; needs endpoint categorization and secret confidence filtering.

### `live_host_probe.sh` (recon.live-host-probe)
- Actions: `probe_live`, `build_contract`
- Providers: httpx, httprobe
- State: basic live probing and contract artifact copy.
- Gap: better schema/field consistency and dedupe.

### `metadata_extraction.sh` (recon.metadata-extraction)
- Actions: `extract_metadata`, `document_recon`
- Providers: exiftool, strings, pdfinfo, metagoofil
- State: basic metadata extraction.
- Gap: normalize key metadata fields (author, software, timestamps, GPS).

### `network_mapping.sh` (recon.network-mapping)
- Actions: `host_discovery`, `port_scan`, `service_enum`
- Providers: nmap, naabu, masscan, fping, ping
- State: basic mapping; parser improved for nmap service/port details.
- Gap: service_enum should emit a cleaner structured summary (ports/services/versions/host scripts) in addition to raw nmap.

### `osint_people.sh` (recon.osint-people)
- Actions: `username_enum`, `profile_correlation`
- Providers: sherlock, maigret, social-analyzer, holehe
- State: basic wrappers.
- Gap: identity correlation and result confidence scoring not implemented.

### `parameter_discovery.sh` (recon.parameter-discovery)
- Actions: `parameter_discovery`
- Providers: arjun, paramspider, x8
- State: basic parameter discovery.
- Gap: dedupe and classify parameters/endpoints.

### `port_discovery.sh` (recon.port-discovery)
- Actions: `fast_scan`, `comprehensive_scan`
- Providers: naabu, rustscan, nmap, masscan
- State: basic scanning.
- Gap: normalize port/service output and avoid mixed noisy formats.

### `report.sh` (recon.report)
- Actions: `render_report`
- Providers: none (local composition)
- State: basic report composition from existing artifacts.
- Gap: should use processed outputs and structured sections per capability.

### `scope_intake.sh` (recon.scope-intake)
- Actions: `normalize_scope`, `wildcard_baseline`, `resolver_pool`
- Providers: none (local normalization) / local DNS checks
- State: baseline scope artifacts (`scope.txt`, wildcard/resolver files).
- Gap: stronger validation and scope typing (domain/url/ip/cidr).

### `screenshot_capture.sh` (recon.screenshot)
- Actions: `screenshot_live`
- Providers: gowitness, eyewitness
- State: basic screenshot capture.
- Gap: output indexing/summary (URL -> screenshot path) is minimal.

### `service_fingerprint.sh` (recon.service-fingerprint)
- Actions: `service_fp`, `version_fp`
- Providers: nmap, httpx, whatweb, amap
- State: basic fingerprint/version probes.
- Gap: structured service/version matrix output.

### `snmp_smb_ldap.sh` (recon.snmp-smb-ldap)
- Actions: `snmp_enum`, `smb_enum`, `ldap_enum`
- Providers: snmpwalk, onesixtyone, nmap, enum4linux, smbclient, ldapsearch
- State: basic enumeration.
- Gap: parse key findings (shares/users/naming contexts/community strings) into structured output.

### `subdomain_discovery.sh` (recon.subdomain-discovery)
- Actions: `passive_enum`, `active_enum`, `recursive_enum`, `brute_force`, `permutation`, `ct_historical`, `resolution`
- Providers: subfinder, amass, assetfinder, findomain, crtndstry, sublist3r, crtsh, shuffledns, dnsx, puredns, gobuster, alterx
- State: best-covered script; has scope filtering and wordlist fallback.
- Gap: better source attribution, confidence, and merged canonical resolution output.

### `takeover.sh` (recon.takeover)
- Actions: `takeover_check`, `cname_verify`
- Providers: nuclei, subjack, dnsx, dig
- State: basic takeover checks.
- Gap: clearer vulnerable-candidate classification and evidence formatting.

### `tech_fingerprint.sh` (recon.tech-fingerprint)
- Actions: `fingerprint`, `waf_detect`
- Providers: whatweb, httpx, webanalyze, wafw00f, nmap
- State: basic fingerprint/WAF hints.
- Gap: normalize tech stack and WAF/CDN confidence.

### `url_harvesting.sh` (recon.url-harvesting)
- Actions: `crawl_urls`, `endpoint_extract`
- Providers: katana, gospider, hakrawler, gau, waybackurls
- State: basic URL harvesting and extraction.
- Gap: classify URLs (js/api/static/params) and dedupe canonically.

### `username_discovery.sh` (recon.username-discovery)
- Actions: `username_enum`, `profile_correlation`
- Providers: sherlock, maigret, whatsmyname, social-analyzer, holehe, blackbird
- State: basic wrappers.
- Gap: profile validation and structured identity output.

### `vhost_discovery.sh` (recon.vhost)
- Actions: `vhost_fuzz`
- Providers: ffuf, gobuster
- State: basic vhost fuzz with wordlist fallback.
- Gap: filter false positives and report only meaningful vhost hits.

### `waf_cdn_detect.sh` (recon.waf-cdn-detect)
- Actions: `waf_detect`, `origin_candidates`
- Providers: wafw00f, whatwaf, httpx, dig, curl
- State: basic WAF/CDN/origin hints.
- Gap: stronger origin candidate validation and confidence labels.

### `whois_intel.sh` (recon.whois-intelligence)
- Actions: `registrant_lookup`, `rdap_lookup`, `reverse_whois`
- Providers: whois, rdap, amass intel
- State: basic WHOIS/RDAP collection.
- Gap: parse key registrant/registrar/date/contact fields into structured output.

## 6. How to improve scripts safely (recommended pattern)

For each action:
1. Define target output fields first (what "good output" means).
2. Run 2-4 providers/commands that contribute real signal.
3. Save raw segment per provider (already supported by `run_provider`).
4. Produce one clean deduped output file with only useful lines.
5. Emit stable line formats (or JSON) so parser/harvest can extract reliably.
6. Do not print banners/progress/provider chatter to clean output.
7. If a required local dependency is missing, use a fallback (wordlist/resolver) or fail with a clear error and no fake artifact.

## 7. Immediate next improvements (recon)

- Standardize all scripts on the same helper pattern (shared `_lib.sh` or identical inline helper).
- Add structured output normalization per action (not just raw tool text).
- Improve parsers for DNS/cert/whois/http headers/tech/vhost/dir/content results.
- Make service/network output human-structured (ports, services, versions, host script findings, DNS metadata).
- Add per-action "minimum useful fields" checks so weak/empty outputs fail clearly.
- Add real target lab fixtures for recon validation (safe local services) and golden processed-output tests.
