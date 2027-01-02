# Surface Phase Blueprint (v4.0.0)

This is the authoritative v4.0.0 blueprint for the attack-surface phase.
Historical baseline: 31 capabilities, 357 operations, schema 1, `lines` parser,
flat per-tool actions.

## 1. Overview and scope

Phase: `surface` (Attack Surface), order 2.

Purpose: convert recon outputs (hosts, URLs, subdomains, ports, services, tech)
into a typed web/API/service surface with endpoints, parameters, auth schemes,
TLS/CDN/WAF intelligence, and confidence-scored findings for vulnerability and
exploitation phases.

Workflow:
1. Consume recon output bindings (scope/subdomains/live_urls/urls/js_assets).
2. Run live/host/port/service/tech/TLS/CDN/WAF chains.
3. Run calibrated content discovery and differential header/vhost/CORS/method matrices.
4. Run API schema synthesis, JS sourcemap/secret extraction, parameter mining,
   upload/websocket/RCE-proof probes.
5. Emit structured outputs and bindings for vulnerability/exploitation/report.

## 2. Contract status (V4-S02)

- File: `scripts/phases/surface/surface.py`
- Manifest schema: `4` (`engine_min_version: 2.0.0`)
- Preserved: 31 capability IDs, 357 legacy action names.
- Added: 24 advanced chained actions -> **381 operations total**.
- Parsers registered: 21 `surface_*_json` parser IDs.
- Every operation has `chain`, `parser`, `output_contract`, `evidence_kind`,
  `timeout_class`, `risk`, `phase`, and `input_bindings` where compatible.
- Runtime emits `84n.phase.result.v1` + `outputs.json` (`84n.outputs.v1`).
- Each step writes `chain/<nn>_<name>/stdout.txt`; `{prev}` passes the prior
  step artifact into the next step.
- Bound outputs resolve from `E84N_INPUT_BINDINGS`, `--input-bindings`, or
  `--input-output`; provenance (`output_id`, source action, timestamp, path)
  is recorded in `input_outputs`.
- Wordlists resolve `E84N_WORDLISTS_DIR` first, then standard directories, then
  a recorded generated fallback; used paths are recorded in the envelope.

## 3. Capability index

All 31 capabilities remain: `surface.httpx-probe`, `surface.port-scan`,
`surface.service-id`, `surface.tech-detect`, `surface.waf-detect`,
`surface.cdn-detect`, `surface.tls-audit`, `surface.favicon-hash`,
`surface.vhost-enum`, `surface.dir-brute`, `surface.param-mine`,
`surface.js-crawl`, `surface.js-extract`, `surface.url-harvest`,
`surface.robots-sitemap`, `surface.api-schema`, `surface.cors-check`,
`surface.methods-check`, `surface.host-header`, `surface.cookie-audit`,
`surface.error-leak`, `surface.backup-files`, `surface.upload-probe`,
`surface.websocket-probe`, `surface.screenshot`, `surface.rce-proof`,
`surface.credential-exfil`, `surface.fs-impact`, `surface.privesc-persist`,
`surface.exposure-proof`, `surface.report`.

Every legacy action is retained with its original command intent; legacy
actions now emit schema 4 chain metadata, parser IDs, output contracts, and
structured result envelopes.

## 4. Advanced actions added

| Capability | Advanced action | Chain intent |
|---|---|---|
| `surface.httpx-probe` | Response Similarity Lattice, Scheme Matrix Probe | Soft-404/size baseline + response similarity; host x scheme x port reachability matrix |
| `surface.port-scan` | Port Reachability Ladder | Bound hosts -> TCP reachability probe -> banner correlation |
| `surface.service-id` | Service CPE Correlate | Bound ports -> nmap version -> CPE extraction |
| `surface.tech-detect` | Tech Stack Pivot | Header/body tech fingerprint -> CMS/framework paths -> pivot URLs |
| `surface.waf-detect` | WAF Evasion Ladder | Baseline -> encoding/query/header mutation ladder -> differential results |
| `surface.cdn-detect` | Origin Pivot Ladder | DNS/MX/TXT -> resolution -> TLS SAN correlation |
| `surface.tls-audit` | TLS JARM Cluster | JARM/TLS headers -> cert metadata -> SAN cluster |
| `surface.favicon-hash` | Favicon Pivot Match | Fetch favicon -> hashes/base64 -> pivot match output |
| `surface.vhost-enum` | Vhost SNI Differential Matrix | Baseline hash -> bound labels -> Host/XFH differential -> hidden vhosts |
| `surface.dir-brute` | Soft404 Similarity Calibrated Brute | Random path calibration -> path probe -> filtered result |
| `surface.param-mine` | Parameter Reflection Matrix | URL/JS/HTML sources -> reflection probes -> mined params |
| `surface.js-crawl` | JS Route Graph Crawl | Script src extraction -> absolute URLs -> route graph |
| `surface.js-extract` | JS Secret Sourcemap Ladder | Bound JS -> fetch/sourcemaps -> secret decode/extract |
| `surface.url-harvest` | Archive Delta Surface Merge | Bound hosts -> CDX history -> merged archive URLs |
| `surface.api-schema` | API Schema Synthesizer | Swagger/OpenAPI/GraphQL discovery -> path extraction |
| `surface.cors-check` | CORS Trust Differential Matrix | Origin/credentials/preflight matrix -> verdict |
| `surface.methods-check` | Method Override Matrix | Native verbs + method override headers -> differential |
| `surface.host-header` | Host Header Cache Poison Matrix | Forwarded/host header matrix -> cache/redirect evidence |
| `surface.upload-probe` | Upload Bypass Matrix | Upload endpoint discovery -> forms -> extension bypass candidates |
| `surface.websocket-probe` | WebSocket Origin Matrix | WS path discovery -> upgrade handshake with hostile Origin |
| `surface.screenshot` | Screenshot Perceptual Cluster | Bound URLs -> screenshots -> deduped cluster list |
| `surface.rce-proof` | RCE Proof Ladder | Bound URLs/params -> parameter command injection proof |
| `surface.report` | Surface Handoff Packager | Artifact inventory -> URL/count summary -> handoff package |

## 5. Output contracts and bindings

Output kinds include `live_urls`, `ports`, `services`, `technologies`,
`waf_cdn`, `cdn`, `tls_audit`, `favicons`, `vhosts`, `content`, `params`,
`urls`, `js_assets`, `archive_urls`, `wellknown`, `api_schema`, `cors`,
`methods`, `host_headers`, `cookies`, `errors`, `backups`, `uploads`,
`websockets`, `screenshots`, `rce_proof`, `credentials`, `fs_impact`,
`privesc`, `exposure`, `report`.

Input bindings declare compatibility so the UI can show only matching saved
outputs (source action + timestamp):
- `surface.httpx-probe`/`port-scan` accept recon `scope`, `subdomains`,
  `hosts`, `live_urls`.
- `surface.dir-brute`/`param-mine`/`js-crawl`/`api-schema` accept `live_urls`,
  `urls`, `js_assets`, `content`, `vhosts`, `api_schema` as appropriate.
- `surface.rce-proof`/`credential-exfil`/`report` accept surface outputs
  (`urls`, `params`, `uploads`, `live_urls`, etc.).

Each action's `output_contract` is `84n.output.v1` with `key`, `attrs`,
`evidence_ref` and artifact roles `raw`, `normalized`, `summary`.

## 6. Failure, timeout, fallback behavior

- Timeout classes map to `short=120s`, `normal=900s`, `long=7200s`,
  `crawl=1800s`.
- Missing provider binaries record `provider missing` errors and a step exit
  code 127 while continuing remaining chain steps (`continue_on_fail=true`).
- Non-zero grep/no-match exit code 1 is not treated as a chain failure.
- Output is normalized/parsed with evidence refs; raw evidence is preserved in
  `raw/` and chain step files.
- Empty output still produces a result envelope and output manifest for
  downstream inspection.

## 7. Evidence / tests run (2027-01-02)

- `python3 -m py_compile scripts/phases/surface/surface.py` PASS.
- `python3 scripts/phases/surface/surface.py --manifest` PASS: schema 4, 31
  capabilities, 381 operations, 21 parsers, all operations have chain metadata.
- `python3 scripts/phases/surface/surface.py --selftest` PASS:
  `{"ok": true, "schema": 4, "capabilities": 31, "operations": 381, "parsers": 21}`.
- Fixture run `surface.httpx-probe Scheme Matrix Probe` produced valid
  `result.json` and `outputs.json` (`live_urls` kind, 3 chain steps).
- Binding fixture `surface.vhost-enum Vhost SNI Differential Matrix` consumed a
  bound `hosts_from` file and recorded provenance in `input_outputs`.

## 8. Next phase

On operator approval, start `V4-S03 vulnerability`. Engine catalog compatibility
testing remains environment-blocked until Rust toolchain is available; Python syntax,
manifest, selftest, and fixture tests run locally.
