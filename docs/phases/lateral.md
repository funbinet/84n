# Lateral Phase Blueprint (v4.0.0)

This is the authoritative v4.0.0 blueprint for the `lateral` phase.

## Contract status (V4 upgrade)

- File: `scripts/phases/lateral/lateral.py`
- Manifest schema: `4` (`engine_min_version: 2.0.0`)
- Preserved: 34 capability IDs and 383 legacy action names.
- Added: 8 advanced chained actions -> **391 operations total**.
- Parsers registered: 34 parser IDs (every operation has parser, chain, output_contract, evidence_kind, risk/phase, input_bindings).
- Runtime emits `84n.phase.result.v1` + `outputs.json` (`84n.outputs.v1`) with parsed assets/findings, artifacts, step chain, and bound-output provenance.
- Input bindings resolve from `E84N_INPUT_BINDINGS` / `--input-bindings` / `--input-output`; the engine/UI shows only compatible saved outputs by source action and timestamp.
- Chain steps write step artifacts and pass output forward (`{prev}` / tmp/out artifact handoff).

## Accepted upstream outputs

- Kinds: `sessions`, `credentials`, `tickets`, `hosts`, `ports`, `internal_services`, `loot`
- Source phases: `exploitation`, `escalation`, `credentials`, `recon`, `surface`

## Capabilities

`lateral.network-discovery`, `lateral.service-enumeration`, `lateral.smb-pivot`, `lateral.winrm-pivot`, `lateral.rdp-pivot`, `lateral.ssh-pivot`, `lateral.ntlm-relay`, `lateral.arp-spoof`, `lateral.llmnr-nbtns-poison`, `lateral.port-forward`, `lateral.socks-pivot`, `lateral.mssql-pivot`, `lateral.session-hijack`, `lateral.internal-web-pivot`, `lateral.vpn-internal-access`, `lateral.ad-recon`, `lateral.adcs-abuse`, `lateral.dns-internal-recon`, `lateral.wmi-pivot`, `lateral.credential-reuse-pivot`, `lateral.packet-capture-pivot`, `lateral.coercion-trigger`, `lateral.firewall-rule-recon`, `lateral.lateral-map-report`, `lateral.dns-discovery`, `lateral.share-harvest`, `lateral.covert-egress`, `lateral.tunnel-mesh`, `lateral.schtask-pivot`, `lateral.named-pipe-pivot`, `lateral.dcom-pivot`, `lateral.rdp-shadow`, `lateral.low-noise-enum`, `lateral.exchange-pivot`

## Advanced actions added

| Capability | Advanced action |
|---|---|
| `lateral.network-discovery` | Pivot Planner |
| `lateral.socks-pivot` | Tunnel Mesh Orchestrator |
| `lateral.smb-pivot` | Protocol Adapter Ladder |
| `lateral.ntlm-relay` | Coercion Relay Chain |
| `lateral.ad-recon` | Internal AD Graph Ladder |
| `lateral.ssh-pivot` | SSH Hop Verification |
| `lateral.internal-web-pivot` | Internal Web via Proxy |
| `lateral.lateral-map-report` | Lateral Path Evidence Packager |

## Output processing / parsers

All operations emit compact normalized assets/findings with evidence refs; raw evidence is preserved. Phase parser IDs follow `*_json` naming. Downstream actions consume bound outputs through the UI output dropdown filtered by accepted kinds/source phase.

## Failure / fallback behavior

Missing provider binaries or failed chain steps record errors and continue; timeout classes map to the phase TIMEOUTS table; empty output still produces result/outputs envelopes for downstream inspection. External tools without binaries fall back to curl/openssl/bash/python probes where implemented.

## Evidence / tests run (2027-01-02)

- `python3 -m py_compile scripts/phases/lateral/lateral.py` PASS.
- `python3 scripts/phases/lateral/lateral.py --manifest` PASS: schema 4, 34 capabilities, 391 operations, 34 parsers, all chains present.
- `python3 scripts/phases/lateral/lateral.py --selftest` PASS.
- Fixture run produced valid `result.json` + `outputs.json` and bound-output provenance where applicable.
- Engine `cargo test` remains environment-blocked (no cargo); manifest keeps legacy fields for compatibility.
