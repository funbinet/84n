# Wireless Phase Blueprint (v4.0.0)

This is the authoritative v4.0.0 blueprint for the `wireless` phase.

## Contract status (V4 upgrade)

- File: `scripts/phases/wireless/wireless.py`
- Manifest schema: `4` (`engine_min_version: 2.0.0`)
- Preserved: 21 capability IDs and 358 legacy action names.
- Added: 8 advanced chained actions -> **366 operations total**.
- Parsers registered: 21 parser IDs (every operation has parser, chain, output_contract, evidence_kind, risk/phase, input_bindings).
- Runtime emits `84n.phase.result.v1` + `outputs.json` (`84n.outputs.v1`) with parsed assets/findings, artifacts, step chain, and bound-output provenance.
- Input bindings resolve from `E84N_INPUT_BINDINGS` / `--input-bindings` / `--input-output`; the engine/UI shows only compatible saved outputs by source action and timestamp.
- Chain steps write step artifacts and pass output forward (`{prev}` / tmp/out artifact handoff).

## Accepted upstream outputs

- Kinds: `interfaces`, `wireless_targets`, `captures`, `credentials`, `handshakes`
- Source phases: `wireless`, `credentials`, `recon`

## Capabilities

`wireless.interface-setup`, `wireless.monitor-capture`, `wireless.ap-discovery`, `wireless.handshake-capture`, `wireless.pmkid-attack`, `wireless.deauth-testing`, `wireless.evil-twin`, `wireless.wpa-crack`, `wireless.wep-crack`, `wireless.wps-attacks`, `wireless.wpa3-dragonfly`, `wireless.bt-recon`, `wireless.iot-ble-sweep`, `wireless.captive-portal`, `wireless.rogue-dhcp`, `wireless.wifi-mitm`, `wireless.packet-analysis`, `wireless.spectrum-survey`, `wireless.probe-privacy`, `wireless.isolation-testing`, `wireless.audit-reporting`

## Advanced actions added

| Capability | Advanced action |
|---|---|
| `wireless.interface-setup` | Signal Aware Adapter Setup |
| `wireless.ap-discovery` | Signal Aware Survey Orchestrator |
| `wireless.handshake-capture` | Capture Quality Ladder |
| `wireless.wpa-crack` | WPA Words Rules Ladder |
| `wireless.wps-attacks` | WPS Lockout Aware Ladder |
| `wireless.evil-twin` | Evil Twin Portal Ladder |
| `wireless.bt-recon` | BLE Device Inventory |
| `wireless.packet-analysis` | Packet Capture Analysis Ladder |

## Output processing / parsers

All operations emit compact normalized assets/findings with evidence refs; raw evidence is preserved. Phase parser IDs follow `*_json` naming. Downstream actions consume bound outputs through the UI output dropdown filtered by accepted kinds/source phase.

## Failure / fallback behavior

Missing provider binaries or failed chain steps record errors and continue; timeout classes map to the phase TIMEOUTS table; empty output still produces result/outputs envelopes for downstream inspection. External tools without binaries fall back to curl/openssl/bash/python probes where implemented.

## Evidence / tests run (2027-01-02)

- `python3 -m py_compile scripts/phases/wireless/wireless.py` PASS.
- `python3 scripts/phases/wireless/wireless.py --manifest` PASS: schema 4, 21 capabilities, 366 operations, 21 parsers, all chains present.
- `python3 scripts/phases/wireless/wireless.py --selftest` PASS.
- Fixture run produced valid `result.json` + `outputs.json` and bound-output provenance where applicable.
- Engine `cargo test` remains environment-blocked (no cargo); manifest keeps legacy fields for compatibility.
