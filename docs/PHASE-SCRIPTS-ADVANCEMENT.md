# Phase Script Advancement Plan (v4.0.0)

This is the authoritative plan for improving the eleven phase scripts under
`scripts/phases/`. It expands `docs/PHASE-SCRIPTS-REENGINEERING.md` for the
v4.0.0 program. It is also the contract the engine, UI, and scripts share for
chained execution, saved outputs, output-as-input selection, and parsing.

Primary rule: **improve one script at a time, preserve all existing capability
and action IDs, commit and push each completed script, and wait for operator
approval before starting the next.**

## 1. Current baseline evidence

The scripts are large in line count but mechanically basic:

- `recon.py`: 35 capabilities, 351 operations, schema 3, no `chain` field,
  `lines` parser, flat command lists.
- `surface.py`: 31 capabilities, 357 operations, schema 1, `lines`.
- `vulnerability.py`: 22 capabilities, 258 operations, schema 3, `lines`/`json`.
- `payload.py`: 21 capabilities, 254 operations, schema 1, mostly one tool call
  per operation, no payload vault persistence.
- `exploitation.py`: 27 capabilities, 431 operations, schema 1, oversized
  monolith (22,536 lines) of templated tool calls.
- `escalation.py`: 32 capabilities, 376 operations, schema 3, `lines`.
- `credentials.py`: 25 capabilities, 286 operations, schema 3, `lines`.
- `lateral.py`: 34 capabilities, 383 operations, schema 3, `lines`.
- `persistence.py`: 19 capabilities, 228 operations, schema 1, `lines`.
- `wireless.py`: 21 capabilities, 358 operations, schema 1, `lines`.
- `ctf.py`: 15 capabilities, 291 operations, schema 6, has a solver core and
  hypotheses/flags but legacy manifest/CLI glue and `lines` only.

Across all eleven manifests: zero `chain` entries, zero `wordlist_refs`, no
result-envelope writers (`84n.phase.result.v1`), no output binding metadata,
and no per-phase blueprint for nine phases. Outputs are raw stdout/line lists
with text heuristics, not compact structured records linked to evidence.

## 2. Target script contract (schema 4 canonical)

The engine must accept legacy schemas 1/3/6 while scripts migrate one by one,
and treat schema 4 as the new canonical contract. Existing IDs remain stable;
new capabilities/actions may be added.

### 2.1 Manifest requirements per operation

```json
{
  "index": 0,
  "name": "Passive Enumeration Chain",
  "label": "PASSIVE ENUMERATION CHAIN",
  "binary": "phases/recon/recon.py",
  "args": ["--run", "--capability", "recon.subdomain-discovery", "--action", "Passive Enumeration Chain", "--target", "{target}"],
  "runner": "script",
  "parser": "recon_subdomain_json",
  "timeout_class": "long",
  "risk": "R1",
  "noise": "low",
  "idempotent": true,
  "requires_artifacts": ["artifact:scope.txt"],
  "provides": ["artifact:subs.txt", "asset:domain"],
  "out_file": "artifacts/recon/subdomains/subs.json",
  "output_contract": {
    "schema": "84n.output.v1",
    "kind": "subdomains",
    "fields": ["host", "ip", "cname", "sources", "confidence"],
    "artifact_roles": ["raw", "normalized", "summary"]
  },
  "input_bindings": [
    {
      "key": "domains_from",
      "type": "output",
      "accepts": {
        "kinds": ["domains", "subdomains", "scope"],
        "capabilities": ["recon.scope-intake", "recon.subdomain-discovery"],
        "phases": ["recon"]
      },
      "mode": "file",
      "required": false
    }
  ],
  "wordlist_refs": ["subdomains"],
  "chain": [
    {"name": "seed", "tool": "python3", "role": "resolve", "required": true, "in": [], "out": "scope.txt"},
    {"name": "passive", "tool": "subfinder", "role": "discover", "required": false, "continue_on_fail": true, "in": ["scope.txt"], "out": "raw/passive.txt", "parser": "subfinder_lines"},
    {"name": "normalize", "tool": "python3", "role": "normalize", "required": true, "in": ["raw/passive.txt"], "out": "subs.json", "parser": "recon_subdomain_json"}
  ]
}
```

Rules:
- Every operation has an explicit `parser` ID and a `chain` (non-empty unless
  genuinely atomic, in which case include a one-step chain).
- Chain steps declare `required`, `continue_on_fail`, `in`, `out`, `parser`,
  and role (`resolve|probe|discover|verify|parse|normalize|write`).
- Downstream steps consume files/JSON produced upstream, never scrape screen
  output.
- Manifest `providers` lists every binary the phase may invoke; missing tools
  produce a typed provider-missing result, not silent empty success.
- Wordlists resolve `E84N_WORDLISTS_DIR` first through `wordlist_refs` logical
  names, then optional fallback; the manifest and result envelope record which
  path was used.

### 2.2 Chain execution semantics

- Execute steps in declared order with per-step timeout (short/normal/long/crawl
  mapped to seconds from a single constant table).
- Required step failure stops the chain and sets result status `partial` if
  upstream evidence exists, otherwise `failed`.
- Optional step failure (`continue_on_fail: true`) records error + provider
  fallback and continues; never discards upstream evidence.
- Every step records `name`, `argv`, `exit_code`, `started_at`, `finished_at`,
  `duration_ms`, `stderr` (trimmed), `required`, `provider`, `output_artifact`.
- Add adaptive fallback ladders: for each role list primary tool, fallback
  tools, and builtin script fallback (e.g. curl/openssl/python) so missing
  providers degrade gracefully while recording fallback.
- Support `--input-output` / `E84N_INPUT_OUTPUT` and multiple
  `--input-binding key=path_or_output_id`. Also accept a JSON bindings file
  `E84N_INPUT_BINDINGS` (map of input key to resolved output file path + output
  id + parsed JSON path). Engine resolves DB output IDs to local artifact
  paths/JSON before invoking the script.
- Bound output files are exposed as templated tokens (`{bound_urls}`,
  `{bound_hosts}`, `{bound_creds}`, plus generic `{bound_<key>}`), and the
  script records provenance (`input_outputs`) in the result envelope. For
  structured binding mode, parsed JSON is injected through the binding path and
  can be filtered/transformed by chain steps.

### 2.3 Result envelope and output manifest

Every run writes to stdout (human summary), `E84N_RESULT_PATH` (or
`--json-result`) a `84n.phase.result.v1` object, and an `outputs.json` output
manifest in the run directory. The envelope extends the existing schema with:

```json
{
  "schema": "84n.phase.result.v1",
  "phase": "recon",
  "capability_id": "recon.subdomain-discovery",
  "action": "Passive Enumeration Chain",
  "target": "example.com",
  "status": "done",
  "exit_code": 0,
  "started_at": "2027-01-02T12:00:00Z",
  "finished_at": "2027-01-02T12:02:00Z",
  "duration_ms": 120000,
  "steps": [{"name": "passive", "argv": ["subfinder", "-d", "example.com"], "exit_code": 0, "duration_ms": 10240, "required": true, "output_artifact": "raw/passive.txt"}],
  "artifacts": [{"kind": "subdomains", "path": "subs.json", "lines": 42, "sha256": "..."}],
  "outputs": [{
    "kind": "subdomains",
    "schema": "84n.output.v1",
    "parser_id": "recon_subdomain_json",
    "path": "subs.json",
    "preview": "first compact lines/JSON summary",
    "tags": ["recon", "subdomains"],
    "parsed": {"assets": [{"kind": "host", "key": "api.example.com", "attrs": {"ip": "1.2.3.4", "sources": ["ct"]}}], "findings": [], "unparsed_count": 0}
  }],
  "parsed": {"schema_version": "v1", "assets": [], "findings": [], "unparsed_count": 0},
  "input_outputs": [{"input_key": "domains_from", "output_id": "out_...", "source_action": "Passive Sweep", "source_timestamp": "..."}],
  "errors": [],
  "wordlists_used": [{"name": "subdomains", "path": "...", "fallback": false}],
  "egress": {"profile": "direct", "mode": "direct"}
}
```

Parsing pipeline stages (script side + engine side):
1. Raw capture per step (immutable artifact).
2. Tool-specific parser (`nmap_xml`, `httpx_json`, `nuclei_json`,
   `dnsx_json`, `ffuf_json`, `subfinder_lines`, ... plus new phase parsers).
3. Normalizer to canonical `assets`/`findings`/`credentials`/`sessions`/etc.
4. Dedupe + sort + scope filter + evidence ref attach.
5. Summary/preview generation with counts and meaningful lines only.
6. Output manifest emission for DB ingestion (`outputs`, `output_artifacts`,
   `findings_norm`, `output_edges`).

Engine stores each output with source action name, capability, phase, target,
tenant, timestamps, parser schema, and artifact paths. Raw evidence stays
available but the UI default shows compact processed output and parsed cards.

## 3. Output-as-input selection contract

No separate output-management screen is required. The output selection lives
inside each action input field:

1. Manifest operation declares `input_bindings` with `key`, `type: "output"`,
   and `accepts` filters (`kinds`, `capabilities`, `actions`, `phases`).
2. API `GET /api/v2/outputs?phase=&capability_id=&operation=&input_key=&target_id=`
   returns only compatible, non-empty outputs for that input, newest first.
3. UI renders a dropdown for the input with entries formatted as:
   `ACTION NAME - YYYY-MM-DD HH:MM:SS` plus secondary line
   `capability / phase / target / N items`, with inline preview on focus.
4. Default scope is same tenant + same target; user can switch target if action
   allows cross-target. Selecting sets `input_bindings[input_key] = { output_id }`
   and stores human-readable source metadata for run history.
5. Scripts receive resolved file/JSON paths via engine env and bindings; they can
   also run standalone by passing `--input-output <id>` (engine CLI helper) or
   `--input-file key=path`.
6. When no compatible output exists, the field falls back to manual text/URL/file
   entry so actions stay usable standalone.

Suggested binding types by phase:

| Source output kind | Consumed by (examples) |
|---|---|
| `domains`, `subdomains`, `hosts`, `live_urls`, `styles` | surface, recon, vulnerability, ctf |
| `ports`, `services`, `technologies`, `waf_cdn` | surface, vulnerability, exploitation |
| `params`, `endpoints`, `api_schema`, `js_secrets` | vulnerability, exploitation, ctf |
| `vulnerabilities`, `exploit_candidates` | exploitation, escalation |
| `sessions`, `credentials`, `hashes`, `tickets` | escalation, credentials, lateral, persistence, c2 |
| `payloads` | exploitation, payload, persistence, c2 |
| `listeners`, `c2_sessions`, `loot` | payload, lateral, persistence, c2 |
| `flags`, `flag_candidates`, `decoded_artifacts` | ctf, reports |

## 4. Script phase order and approval workflow

Order: `recon -> surface -> vulnerability -> payload -> exploitation ->
escalation -> credentials -> lateral -> persistence -> wireless -> ctf`.

For each script:
1. Re-read current script manifest and all actions; snapshot capability/action
   IDs.
2. Upgrade runtime wrapper (manifest normalization to schema 4, chain runner,
   parser pipeline, result envelope, output manifest, wordlist resolution,
   input binding resolution, provider fallback).
3. Upgrade every existing action into a chained advanced pipeline and add new
   advanced capabilities/actions where listed below. Keep old IDs/names; add
   new IDs/names without renaming.
4. Add fixture/self-test for manifest schema, chain execution, envelope
   validation, parser mapping, output binding, and fallback behavior.
5. Update that phase's blueprint/matrix doc to describe new actions, chains,
   parsers, outputs, bindings, failure modes.
6. Run `python3 -m py_compile`, manifest validation, script self-tests.
7. Commit and push changes for that script; stop and wait for operator approval
   before next script.

## 5. Per-phase advancement blueprints

Each section below gives the phase purpose, current baseline, the advanced
methodology mindset, concrete new/extended actions and chains, parser outputs,
and output bindings. Names are new working method labels for 84n; commands are
examples of implementation, not a ceiling.

### 5.1 V4-S01 Recon

Baseline: 35 capabilities, 351 operations, schema 3, mostly flat short command
lists, no parsed structured output, no output bindings.

Operator goal: build a complete, deduplicated, confidence-scored attack surface
graph with minimal manual terminal work.

Advanced methods and chains:
- **Wildcard Entropy Noise Floor**: before brute/permutation, probe multiple
  random labels at depths 1-3, collect IP/CNAME/HTTP status/body-length/body
  hash/TLS cert fingerprints, derive a wildcard fingerprint set, then filter
  every discovery candidate against it (classic wildcard IP matching plus
  response-similarity noise floor).
- **CT Log Grammar Synthesis**: pull crt.sh/certspotter/CT streams, parse
  SAN/CN, infer naming grammar (service-env-region-number), generate predicted
  candidates, resolve with dnsx/puredns, and rank by grammar support + CT
  history + DNS existence.
- **Origin Flight Correlation**: for CDN-fronted targets, combine historical
  DNS (SecurityTrails/Wayback passive where available), TLS certificate SAN
  overlap, favicon hash, JARM/JA3S-like TLS fingerprints, ASN/CIDR neighbors,
  and direct-IP HTTP differential requests (Host/SNI matrix) to find origin IPs.
- **JS Source Ladder**: crawl JS bundles, follow sourceMappingURL/source maps,
  parse webpack chunk graph, extract endpoints/params/secrets (mapbox, AWS,
  GitHub, Stripe, JWT-like, internal hostnames), decode base64/URL-encoded
  configs, and feed endpoints into parameter/API discovery.
- **Cloud Bucket Grammar**: derive candidate bucket names from domain/org/app/
  environment suffixes, test S3/GCS/Azure/R2 endpoints, distinguish
  exists/private/public/listable via response signature, detect takeover and
  write permissions.
- **Takeover Graph**: follow CNAME chains, classify dangling DNS by provider
  fingerprint, HTTP body signatures, TLS SAN mismatch, NS/MX dangling records,
  nested loops; emit takeover candidates with provider + confidence.
- **Vhost/SNI Differential Matrix**: matrix Host header x SNI x HTTP/2
  authority x X-Forwarded-Host x path; compare baseline body simhash, status,
  length, title; emit hidden vhosts/routes.
- **Parameter Grammar Mining**: mine HTML forms, JS AST-ish tokens, OpenAPI/
  Swagger/GraphQL, archived URLs; rank parameters by source and reflection
  likelihood; output typed params for vulnerability phase.
- **Screenshot Perceptual Clustering**: capture screenshots, compute perceptual
  hash + OCR/title/tech, cluster default/duplicate pages, flag login panels,
  admin consoles, error leaks, and visually distinct apps.
- **Attack Surface Graph Assembly**: merge all outputs with provenance,
  first/last seen, confidence, source chain, and edges (domain -> host -> ip ->
  port -> service -> url -> endpoint -> param -> secret). Final `recon.report`
  renders compact executive + operator evidence.

Outputs/parsers: `scope` (lines/json), `subdomains` (`recon_subdomain_json`),
`dns` (`dnsx_json`/`dig`), `hosts` (`httpx_json`), `ports` (`naabu_json`/
`nmap_xml`), `services` (`nmap_xml`/`httpx_json`), `technologies`
(`whatweb_json`), `urls` (`katana_jsonl`/`gau_jsonl`), `endpoints`
(`ffuf_json`/`arjun_json`), `params`, `secrets` (`js_secret_json`),
`cloud_assets`, `takeovers`, `screenshots` metadata, `graph`.

Output bindings: scope/subdomains -> live probe/port/service/tech/waf; live
URLs -> content/params/api/vhost/js/screenshot/takeover; tech/waf -> origin;
all outputs -> graph/report. Every downstream action exposes output dropdowns
for matching kinds.

### 5.2 V4-S02 Surface

Baseline: 31 capabilities, 357 operations, schema 1, `lines` only, flat
commands.

Goal: turn recon outputs into a deep web/API/service surface with typed
endpoints, parameters, auth schemes, and confidence.

Advanced methods:
- **Response Similarity Lattice**: calibrate soft-404/dynamic pages with
  multiple random paths, compute status/length/simhash/shingle similarity, use
  as filter for all dir/file/backup/upload scans.
- **Request Differential Matrix**: vary method, headers (X-Forwarded-*,
  X-Original-URL, Host), path normalization, trailing slash, case, encoding,
  and HTTP version; diff responses to find hidden routes, middleware bypass, and
  cache behavior.
- **API Schema Synthesis**: combine OpenAPI/Swagger/WSDL/GraphQL introspection/
  HAR/JS route extraction into a typed API schema with auth requirements;
  probe undocumented operations and WebSocket/SSE endpoints.
- **TLS/JARM/Favicon Pivot**: associate unlisted vhosts/hosts by JARM-like
  fingerprint, certificate SAN/issuer, favicon hash, analytics/script IDs, and
  ASN; feed vhost takeover and content discovery.
- **Parameter Canonicalization Probes**: generate candidates from forms/JS/API,
  test reflection, type coercion, array/object, duplicate keys, Unicode/double
  encoding, and semicolon separators; save normalized parameter map.
- **Config/Backup/VCS Ladder**: robots/sitemap -> well-known -> backup/config/
  VCS/dotfile/archive extensions -> source maps -> git exposure -> directory
  recursion; chain discovered paths into JS crawl and param mining.
- **Upload/WebSocket/SSR Surface**: probe upload handlers, multipart behavior,
  extension/MIME validation errors, WebSocket upgrade/socket.io/SSE endpoints,
  GraphQL subscriptions, HTTP/2 push.

Outputs/parsers: `httpx_json`, `nmap_xml`, `whatweb_json`, `wafw00f_json`,
`tlsx_json`, `ffuf_json`, `gobuster_json`, `arjun_json`, `katana_jsonl`,
`gau_jsonl`, `api_schema_json`, `params_json`, `tls_audit_json`.

Bindings: consumes recon `live_urls`/`hosts`/`ports`/`technologies`; emits
`urls`, `endpoints`, `params`, `api_schema`, `vhosts`, `backups`, `uploads`,
`screenshots`, `web_surface_graph` consumed by vulnerability/exploitation.

### 5.3 V4-S03 Vulnerability

Baseline: 22 capabilities, 258 operations, schema 3, mostly one scanner per
action with loose output.

Goal: hypothesis-driven, validated vulnerabilities with evidence and confidence
rather than raw scanner dumps.

Advanced methods:
- **Hypothesis from Surface Graph**: derive testable hypotheses from surface
  outputs (parameter types, technologies, API schema, auth flows) and select
  targeted test chains first, broad scans second.
- **Truth-Ladder Verification**: every finding passes reproduction ladder:
  baseline differential -> second oracle -> minimal proof capture -> confidence
  score -> dedupe key. Suppresses scanner false positives.
- **Differential Oracle Fuzzing**: boolean/time/error/OAST (DNS/HTTP callback)
  probes with jitter-aware timing baselines, statistical threshold, WAF-aware
  mutation ladder (encoding/case/unicode/HPP/comment) and safe retry.
- **CVE-to-Product Graph**: map detected products/versions to CVE/nuclei
  templates by tag/product/version, prioritize by reachable service, rank with
  exploitability, hand top candidates to exploitation with evidence.
- **Auth/Logic Bypass Matrix**: IDOR object-ID permutation, JWT alg/none/claim/
  key confusion probes, OAuth redirect/state/scope abuse, role-header/method
  swap, forced browsing, rate-limit boundary.
- **Injection Ladder**: SQLi/XSS/command/SSTI/LFI/SSRF/XXE/deserialization/
  file-upload/GraphQL/API-specific chains that carry discovered context
  (params, tokens, endpoints) between steps and capture proof payloads.
- **Finding Validation & Proof**: validate each injected finding with a second
  request, store request/response artifact, assign severity/confidence and
  evidence output link; feed confirmed findings to exploitation.

Outputs/parsers: `nuclei_jsonl`, `sqlmap_json`, `dalfox_jsonl`, `nikto_json`,
`ffuf_json`, custom `vuln_finding_json` with `kind`, `severity`, `confidence`,
`request`, `response_hash`, `evidence_ref`, `dedupe_key`.

Bindings: consumes surface `urls`/`params`/`api_schema`/`technologies`;
emits `vulnerabilities`, `exploit_candidates`, `proofs` consumed by exploitation
and reports.

### 5.4 V4-S04 Payload

Baseline: 21 capabilities, 254 operations, schema 1; mostly msfvenom templated
commands and tool output, no saved payload vault or listener coupling.

Goal: click-to-generate payloads saved in the vault, validated, encoded, and
usable directly by exploitation/persistence/C2 actions.

Advanced methods:
- **Payload Forge Templates**: catalog templates for shellcode, ELF/EXE/Mach-O/
  DLL/so/APK/IPA/JS/JSP/PHP/ASPX/Python/Go/Rust/war, staged/stageless,
  reverse/bind, meterpreter/sliver/havoc/custom, with defaults and validation.
- **Listener-Coupled Generation**: select listener/profile -> auto-fill
  LHOST/LPORT/callback/scheme/URI/user-agent; generate payload metadata linking
  template, encoder chain, listener, target; write file into payload vault with
  DB record and hash; support local fallback generators when msfvenom absent
  (gcc/nasm/openssl/zip/python).
- **Encoder/Evasion Ladder**: multi-layer encode/encrypt/pack chain (xor,
  base64, gzip, aes, shikata/sliver encoders, strip/sign replacement, packers,
  AMSI/ETW-friendly templates, sleep/obfuscation options), round-trip decode
  verification and entropy/size/hash report.
- **Payload Lineage & Binding**: generated payload artifact is output kind
  `payload`; dropdown filters to same target/listener; exploitation, stager,
  deliver, webshell actions can bind it automatically; UI previews metadata and
  download.
- **Stager/Listener/Web Delivery Prep**: generate one-liners, base64 encoded
  PowerShell, certutil/curl/wget variants, HTTP/DNS delivery config, validate
  syntax; output all delivery options from one chain.
- **Compatibility Verification**: `file`/objdump/readelf/strings/pefile checks,
  platform/arch/format match validation, size caps, missing-tool fallback, save
  validation artifacts.

Outputs/parsers: `payload_artifact_json` with template, kind, platform, arch,
format, size, sha256, encoded_chain, listener_id, validation.

Bindings: consumes listener/C2 profiles, target, existing payloads for
re-encoding; emits `payloads` consumed by exploitation/persistence/C2.

### 5.5 V4-S05 Exploitation

Baseline: 27 capabilities, 431 operations, schema 1, 22,536 lines of flat
single-tool templates.

Goal: verified exploitation that takes typed findings/assets/payloads as input,
tries safe adaptive variants, captures proof, and creates sessions/credentials
for post-exploitation.

Advanced methods:
- **Exploit Decision Ladder**: map vulnerability/tech/port/API outputs to
  exploit adapters; run non-destructive canary probe -> exploit variant ->
  verification command -> proof capture. Try alternate adapters/formats on
  failure.
- **Payload + Listener Binding**: consume payload vault output + C2 listener;
  deploy webshell/stager/exploit, parse response for session/token/shell ID,
  register C2 session, attach output evidence.
- **Multi-Step Exploit Chains**: compose exploit chains with parsed handoff:
  SSRF -> cloud metadata -> credentials; LFI -> log poison/php filter -> RCE;
  upload -> traversal -> RCE; SQLi -> file read/write -> shell; OAuth/session
  abuse -> admin -> RCE. Each step consumes artifacts/tokens from prior step.
- **Blind/OOB Verification**: local callback listener captures DNS/HTTP/JNDI
  hits; correlate to exploit attempt, record proof; used for SSRF/XXE/Log4Shell/
  deserialization.
- **WAF-Aware Variant Ladder**: encode/case/padding/header variants and
  multi-request timing; stop on success, retain failed variant evidence.
- **Post-Exploitation Handoff**: successful proof emits `sessions`, `shells`,
  `credentials`, `loot` outputs consumed by escalation/credentials/lateral/C2.
- **Exploit-DB/Product Mapping**: searchsploit/nuclei/metasploit/SQLmap
  adapters with product-version context; verify exploit applicability before
  firing.

Outputs/parsers: `exploit_result_json` (`status`, `proof`, `session`,
`credentials`, `commands`, `evidence`), tool-specific parsers (`nuclei_jsonl`,
`sqlmap_json`, `metasploit_json`, `http_proof_json`).

Bindings: consumes `vulnerabilities`/`exploit_candidates`/`endpoints`/`params`/
`payloads`/`listeners`; emits `exploited_hosts`, `sessions`, `credentials`,
`loot`, `proofs`.

### 5.6 V4-S06 Escalation

Baseline: 32 capabilities, 376 operations, schema 3, `lines` only, flat commands.

Goal: automated host/AD local privilege escalation triage and proof-based
exploitation with fallback ladder.

Advanced methods:
- **Host Triage Score Engine**: collect OS/kernel/packages/users/sudo/suid/
  caps/cron/services/timers/mounts/network/containers/AD context, cross-reference
  GTFOBins/PEASS/exploitdb/CVE knowledge, rank escalation vectors with confidence
  and required conditions.
- **Linux Escalation Ladder**: SUID/SGID -> GTFOBins, capabilities, sudo version
  and allowed commands, cron/timer writable scripts, PATH hijack, LD_PRELOAD/
  ld.so.conf, NFS no_root_squash, Docker/container socket, logrotate, polkit/
  PwnKit, kernel CVEs (Dirty Pipe/Pipe/OverlayFS/io_uring), writable service
  units, database UDF, web root to service.
- **Windows/AD Escalation Ladder**: token privileges, unquoted service path,
  service ACL, registry autorun, scheduled task, AlwaysInstallElevated,
  SeImpersonate Potato family, credentials in files/memory, ADCS ESC1-8,
  Kerberos delegation, DCSync rights, MSSQL xp_cmdshell/impersonation.
- **Proof-First Exploitation**: every escalation attempt includes verifier
  (`id`, `whoami /priv`, read flag/proof file, callback) and captures proof
  artifact; on failure parse error and try next vector from ranked list.
- **Container Escape Ladder**: exposed docker/containerd socket, privileged
  container, hostPath mounts, cgroup release_agent, runc CVEs, metadata escape.

Outputs/parsers: `host_triage_json`, `privesc_vector_json`, `proof_json`,
`escalation_result_json`.

Bindings: consumes `sessions`/`credentials`/`hosts`/`ports`/`loot`; emits
`root_proof`, `escalated_hosts`, `new_credentials`, `persistence_handles`.

### 5.7 V4-S07 Credentials

Baseline: 25 capabilities, 286 operations, schema 3, `lines` only; crack/spray
commands lose structured valid credential records.

Goal: normalize, crack, validate, and route credentials across phases with
lockout-aware spraying and reusable credential bindings.

Advanced methods:
- **Credential Material Router**: detect hash/secret type (hashid/john/hashcat
  auto), route to correct crack mode; combine downloaded wordlists + org grammar
  + found usernames/emails into custom wordlist generation; rules/mask/hybrid
  chains; stop on first valid crack.
- **Harvest Ladder**: Linux/Windows memory/files/configs, browser stores,
  SSH keys, cloud metadata/IMDS, K8s/Docker secrets, git history, logs,
  environment, database dumps; parse all into normalized credential records
  with source and confidence.
- **Lockout-Aware Spray Matrix**: build user x secret candidates from outputs
  and domain grammar; select protocol adapters (SSH/SMB/WinRM/RDP/HTTP/DB/LDAP/
  Kerberos), low-and-slow jitter, threshold tracking, stop-on-success, record
  valid/sprayed status; emit validated creds for reuse.
- **AD/Kerberos Pipeline**: AS-REP roast, Kerberoast, DCSync/secretdump,
  ADCS enrollment, ticket extraction -> crack/relay/lateral bindings; parse
  tickets and hashes into typed outputs.
- **Credential Provenance & Binding**: each output has `principal`, `secret`,
  `kind`, `source`, `valid`, `target`, `service`, `last_tested`; UI/action
  dropdown can select validated credentials for lateral/persistence/DB actions
  without retyping secrets.

Outputs/parsers: `credential_json`, `hash_json`, `crack_result_json`,
`spray_result_json`, `ticket_json`.

Bindings: consumes `hashes`/`hashes`/`pcap`/`sessions`/`shares`/`loot`/`users`
outputs; emits `credentials`, `valid_credentials`, `hashes`, `tickets`.

### 5.8 V4-S08 Lateral

Baseline: 34 capabilities, 383 operations, schema 3, `lines` only; pivots are
isolated commands.

Goal: plan and execute multi-hop lateral movement using graph of reachability,
credentials, sessions, and live tunnels with verification and cleanup.

Advanced methods:
- **Pivot Planner**: from sessions/credentials/network/service outputs, build a
  reachability graph (host -> protocol -> credential -> next host), compute
  shortest/quietest path, rank hops by stealth/success probability, produce
  executable plan and chain actions.
- **Tunnel Mesh Orchestrator**: allocate local ports, start/health-check/tear
  down chisel/ligolo/ssh/socks/port-forward/sshuttle, route tool traffic via
  proxy env, record tunnel artifacts and teardown handles.
- **Protocol Adapter Ladder**: SSH/SMB/WinRM/RDP/WMI/DCOM/MSSQL/VNC/Redis/
  Docker/Kubernetes/Exchange/Ansible; verify access with id/whoami and hostname
  before pivoting; parse output for session creation.
- **Coercion + Relay Chain**: PetitPotam/EFSRPC/PrinterBug/DFSCoerce trigger ->
  ntlmrelayx to SMB/LDAP/ADCS -> parse relay success -> create credential/
  session output, stop/cleanup.
- **Internal Recon via Pivot**: automatically route nmap/httpx/ffuf/nuclei/
  smb enumeration through active tunnel; outputs bind back to surface/vuln
  actions; attach pivot path evidence.
- **Access Verification & Cleanup**: every successful hop records proof, tunnel
  route, credentials used, and teardown commands; failed hop records typed
  failure reason.

Outputs/parsers: `lateral_path_json`, `session_json`, `tunnel_json`,
`share_json`, `ad_object_json`.

Bindings: consumes `sessions`/`credentials`/`tickets`/`hosts`/`ports`/`shares`/
`internal_services`; emits `pivot_paths`, `tunnels`, `internal_access`,
`new_hosts` consumed by persistence/credentials/C2.

### 5.9 V4-S09 Persistence

Baseline: 19 capabilities, 228 operations, schema 1, `lines` only; no inventory
or teardown state.

Goal: technique matrix with install/verify/teardown lifecycle and first-class
persistence inventory linked to target/host/session.

Advanced methods:
- **Persistence Playbook Matrix**: map OS/privilege/platform to techniques;
  generate exact install/verify/teardown chain for each, check prerequisites
  before install, record handle/artifact for later cleanup.
- **Linux Ladder**: cron, systemd service/timer, .bashrc/profile, SSH
  authorized_keys, PAM/LD_PRELOAD/ld.so.preload, init/rc.local, kernel module,
  webshell, user add/backdoor, package hook, supervisor, DB triggers.
- **Windows/AD Ladder**: registry Run/RunOnce, scheduled task, service,
  startup folder, WMI subscription, COM hijack, DLL side-load, backdoor user,
  Golden Ticket/ADCS cert, GPO, WinRM, IIS module.
- **Cloud/Container/Network Ladder**: cloud IAM access key/user/role, Lambda/
  Cloud Function, SSM, container entrypoint/cron, K8s DaemonSet/Webhook,
  DNS persistence, rogue AP, HTTP/SOCKS beacon.
- **Stealth + Resilience Scoring**: choose least-noise technique matching
  privilege/OS; verify persistence actually triggers; record artifact hash,
  trigger condition, detection notes; emit teardown commands.
- **Inventory & Verification**: output persistence inventory with ID, host,
  technique, artifact, status, verify command, teardown command; report/audit
  consumes it.

Outputs/parsers: `persistence_inventory_json`, `persistence_install_json`,
`verify_json`, `teardown_json`.

Bindings: consumes `sessions`/`root_proof`/`credentials`/`c2_profiles`/`loot`;
emits `persistence_handles`, `persistence_inventory`.

### 5.10 V4-S10 Wireless

Baseline: 21 capabilities, 358 operations, schema 1, `lines` only; many flat
aircrack/reaver/bluetooth commands.

Goal: signal-aware wireless/BLE/IoT engagement pipeline from survey to captured
material, cracked keys, and credential/loot outputs.

Advanced methods:
- **Signal-Aware Survey Orchestrator**: interface inventory/capability check,
  monitor mode setup, multi-channel survey, AP/client scoring by signal,
  encryption, client count, channel occupancy, WPS/PMF; produce ranked target
  list and adapter selection.
- **Capture Quality Ladder**: channel lock target BSSID, multi-adapter
  handshake/PMKID capture (hcxdumptool/hcxpcapngtool/aireplay), validate EAPOL
  pair/PMKID quality, deauth fallback, retry logic, convert to hashcat format;
  output only validated capture artifacts.
- **WPA/WPA3/WPS/WEP Ladder**: wordlist/rules/mask cracking from output
  bindings; WPS pixie/brute with lockout awareness; WPA3 SAE/dragonfly capture
  and transition-mode downgrade strategies; WEP IV/PTW; output cracked PSK and
  verify.
- **Evil Twin/Captive Portal/Karma**: clone SSID, hostapd/dnsmasq setup, portal
  credential harvest, DNS/MITM capture, validate credentials, save output,
  teardown.
- **RF/BLE/IoT Sweep**: bluetooth/BLE scan/connect/GATT enumeration, Zigbee/
  sub-GHz where tools exist, signal capture/decoded output; normalize device
  inventory.

Outputs/parsers: `wireless_ap_json`, `wireless_client_json`, `capture_json`,
`wireless_key_json`, `ble_device_json`.

Bindings: consumes adapter/interface/target outputs; emits `wireless_keys`,
`handshakes`, `evil_twin_credentials`, `captured_material` consumed by
credentials/ctf/reports.

### 5.11 V4-S11 CTF

Baseline: 15 capabilities, 291 operations, schema 6; already has hypotheses,
flag candidates, validation and solver core, but manifest/CLI glue is legacy
and actions are not fully chained/parsed/output-aware.

Goal: autonomous multi-domain CTF solver that finds and validates flags with
minimal operator hints.

Advanced methods:
- **Flag Grammar Inference**: infer flag format/prefix/structure from challenge
  title, description, provided files, platform conventions, and observed
  strings; support multiple formats and brace-less flags; reject decoys with
  entropy/context/placement scoring.
- **Flag Hunter Control Loop**: triage target kind -> generate hypothesis
  graph -> schedule highest-value actions via output bindings -> decode/extract
  chain -> rank candidates -> validate with secondary oracle/submit URL ->
  stop on valid flag and report proof; bounded runtime/workers/depth.
- **Decoding Ladder**: auto-detect and peel encodings (base64/base32/base85/
  hex/url/rot13/morse/binary/octal/unicode), xor (single/known/repeating),
  vigenere/affine/rsa common attacks, z3/brute where applicable; feed decoded
  artifacts into next step until flag-shaped or exhausted.
- **Stego/Audio/Image Ladder**: metadata/exif, appended data, bitplanes/alpha/
  channels, LSB, zsteg/steghide/stegseek/outguess, spectrogram/DTMF/audio
  decode, QR/barcode/OCR, frame extraction from video; cluster candidate
  outputs and parse.
- **Forensics Ladder**: file carving, archive nesting recurrence, disk
  partition/filesystem walk, deleted file recovery, memory strings/processes,
  pcap TCP/HTTP/DNS/TLS stream reassembly, registry/log/git history, timeline
  correlation; write normalized artifacts with evidence.
- **Web/Pwn/Rev/AD/Mobile/Crypto/Cloud/Jail Chains**: web path/source/lfi/
  sqli/xss/api/backup flag sweep; pwn checksec/leak/ROP/ret2win/shellcode/
  format string/heap; rev static+dynamic+symex/angr/patch; AD enumeration/
  roast/spray/kerberos; mobile jadx/apktool/frida/objection; crypto attacks;
  cloud metadata/buckets/cli; jail escape/sandbox probing. Each chain consumes
  prior output artifacts/URLs/hosts/hashes/flags.
- **Candidate Validation & Score Fusion**: fuse format match, context,
  placement, repeatability, entropy, platform submit result; output ranked
  `flags` with evidence refs and rejected reasons for operator review.

Outputs/parsers: `ctf_triage_json`, `flag_candidate_json`, `decoded_artifact_json`,
`exploit_proof_json`, `flag_report_json`.

Bindings: consumes target files/URLs/host/session outputs from recon/surface/
exploitation if CTF target was produced by earlier phases; emits `flag`,
`flag_candidates`, `proofs`, `solved_challenges`.

## 6. Documentation updates required per script

For each phase script update, append/refresh its blueprint under
`docs/phases/<phase>.md` (create if missing) with:
- capability/action index and stable IDs,
- chain steps and command intent,
- inputs and output bindings/dropdown compatibility,
- parsers/output contracts and compact output expectations,
- failure/timeout/fallback matrix,
- advanced methodology rationale and next recommended actions,
- smoke/fixture status.

Update `docs/phases/ctf-audit-matrix.md` or create phase audit matrices as
needed. Never delete old capability/action documentation without a ticket.

## 7. Definition of done for a phase script

- Manifest schema 4 validates; all existing IDs/names preserved; new
  capabilities/actions documented.
- Every operation has parser, chain, timeout class, wordlist policy if
  applicable, output contract, and input bindings where relevant.
- Script executes chained steps, writes result envelope and `outputs.json`, and
  handles bound outputs from DB/CLI.
- Parsers produce compact normalized assets/findings/credentials/etc with
  evidence refs; no banner-noise false findings.
- Provider fallback and missing-tool paths produce typed errors.
- Self-test passes: manifest, chain fixture, envelope schema, parser fixture,
  binding resolution, fallback.
- `python3 -m py_compile` passes; engine catalog still loads merged manifests.
- Phase blueprint updated.
- Commit pushed and operator notified; wait for approval before next script.
