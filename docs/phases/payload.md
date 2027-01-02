# Payload Phase Blueprint (v4.0.0)

This is the authoritative v4.0.0 blueprint for the `payload` phase.

## Contract status (V4 upgrade)

- File: `scripts/phases/payload/payload.py`
- Manifest schema: `4` (`engine_min_version: 2.0.0`)
- Preserved: 21 capability IDs and 254 legacy action names.
- Added: 8 advanced chained actions -> **262 operations total**.
- Parsers registered: 21 parser IDs (every operation has parser, chain, output_contract, evidence_kind, risk/phase, input_bindings).
- Runtime emits `84n.phase.result.v1` + `outputs.json` (`84n.outputs.v1`) with parsed assets/findings, artifacts, step chain, and bound-output provenance.
- Input bindings resolve from `E84N_INPUT_BINDINGS` / `--input-bindings` / `--input-output`; the engine/UI shows only compatible saved outputs by source action and timestamp.
- Chain steps write step artifacts and pass output forward (`{prev}` / tmp/out artifact handoff).

## Accepted upstream outputs

- Kinds: `listeners`, `c2_profiles`, `payloads`, `credentials`, `urls`
- Source phases: `recon`, `surface`, `vulnerability`, `payload`

## Capabilities

`payload.shellcode-generation`, `payload.payload-encoding`, `payload.binary-weaponization`, `payload.macro-crafting`, `payload.implant-building`, `payload.stager-creation`, `payload.dropper-packaging`, `payload.artifact-obfuscation`, `payload.binary-analysis`, `payload.c2-configuration`, `payload.evasion-testing`, `payload.staging-server`, `payload.delivery-preparation`, `payload.payload-validation`, `payload.payload-testing`, `payload.listener-deployment`, `payload.registry-persistence`, `payload.linux-persistence`, `payload.webshell-deployment`, `payload.dns-c2`, `payload.payload-delivery`

## Advanced actions added

| Capability | Advanced action |
|---|---|
| `payload.shellcode-generation` | Listener Coupled Payload Ladder |
| `payload.payload-encoding` | Multi Layer Encode Verify |
| `payload.artifact-obfuscation` | Obfuscation Ladder |
| `payload.binary-weaponization` | Binary Artifact Validation |
| `payload.stager-creation` | Stager Matrix |
| `payload.payload-validation` | Payload Compatibility Matrix |
| `payload.c2-configuration` | Listener Profile Bind |
| `payload.delivery-preparation` | Delivery Option Matrix |

## Output processing / parsers

All operations emit compact normalized assets/findings with evidence refs; raw evidence is preserved. Phase parser IDs follow `*_json` naming. Downstream actions consume bound outputs through the UI output dropdown filtered by accepted kinds/source phase.

## Failure / fallback behavior

Missing provider binaries or failed chain steps record errors and continue; timeout classes map to the phase TIMEOUTS table; empty output still produces result/outputs envelopes for downstream inspection. External tools without binaries fall back to curl/openssl/bash/python probes where implemented.

## Evidence / tests run (2027-01-02)

- `python3 -m py_compile scripts/phases/payload/payload.py` PASS.
- `python3 scripts/phases/payload/payload.py --manifest` PASS: schema 4, 21 capabilities, 262 operations, 21 parsers, all chains present.
- `python3 scripts/phases/payload/payload.py --selftest` PASS.
- Fixture run produced valid `result.json` + `outputs.json` and bound-output provenance where applicable.
- Engine `cargo test` remains environment-blocked (no cargo); manifest keeps legacy fields for compatibility.
