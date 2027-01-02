# Persistence Phase Blueprint (v4.0.0)

This is the authoritative v4.0.0 blueprint for the `persistence` phase.

## Contract status (V4 upgrade)

- File: `scripts/phases/persistence/persistence.py`
- Manifest schema: `4` (`engine_min_version: 2.0.0`)
- Preserved: 19 capability IDs and 228 legacy action names.
- Added: 8 advanced chained actions -> **236 operations total**.
- Parsers registered: 19 parser IDs (every operation has parser, chain, output_contract, evidence_kind, risk/phase, input_bindings).
- Runtime emits `84n.phase.result.v1` + `outputs.json` (`84n.outputs.v1`) with parsed assets/findings, artifacts, step chain, and bound-output provenance.
- Input bindings resolve from `E84N_INPUT_BINDINGS` / `--input-bindings` / `--input-output`; the engine/UI shows only compatible saved outputs by source action and timestamp.
- Chain steps write step artifacts and pass output forward (`{prev}` / tmp/out artifact handoff).

## Accepted upstream outputs

- Kinds: `sessions`, `root_proof`, `credentials`, `c2_profiles`, `loot`, `payloads`
- Source phases: `exploitation`, `escalation`, `credentials`, `lateral`, `payload`

## Capabilities

`persistence.cron-persistence`, `persistence.systemd-persistence`, `persistence.shell-profile-persistence`, `persistence.ssh-authorized-keys`, `persistence.registry-run-keys`, `persistence.scheduled-task-windows`, `persistence.wmi-subscription`, `persistence.startup-folder`, `persistence.service-persistence-linux`, `persistence.webshell-persistence`, `persistence.dns-persistence`, `persistence.cloud-persistence`, `persistence.backdoor-user`, `persistence.ldaps-persistence`, `persistence.wireless-rogue-ap`, `persistence.macro-autorun-persistence`, `persistence.persistence-audit`, `persistence.persistence-teardown`, `persistence.persistence-verification`

## Advanced actions added

| Capability | Advanced action |
|---|---|
| `persistence.persistence-audit` | Persistence Playbook Matrix |
| `persistence.cron-persistence` | Cron Install Verify Teardown |
| `persistence.systemd-persistence` | Systemd Service Timer Ladder |
| `persistence.ssh-authorized-keys` | SSH Key Persistence Chain |
| `persistence.webshell-persistence` | Webshell Verify Teardown |
| `persistence.registry-run-keys` | Registry Persistence Ladder |
| `persistence.scheduled-task-windows` | Scheduled Task Ladder |
| `persistence.persistence-verification` | Persistence Inventory Verification |

## Output processing / parsers

All operations emit compact normalized assets/findings with evidence refs; raw evidence is preserved. Phase parser IDs follow `*_json` naming. Downstream actions consume bound outputs through the UI output dropdown filtered by accepted kinds/source phase.

## Failure / fallback behavior

Missing provider binaries or failed chain steps record errors and continue; timeout classes map to the phase TIMEOUTS table; empty output still produces result/outputs envelopes for downstream inspection. External tools without binaries fall back to curl/openssl/bash/python probes where implemented.

## Evidence / tests run (2027-01-02)

- `python3 -m py_compile scripts/phases/persistence/persistence.py` PASS.
- `python3 scripts/phases/persistence/persistence.py --manifest` PASS: schema 4, 19 capabilities, 236 operations, 19 parsers, all chains present.
- `python3 scripts/phases/persistence/persistence.py --selftest` PASS.
- Fixture run produced valid `result.json` + `outputs.json` and bound-output provenance where applicable.
- Engine `cargo test` remains environment-blocked (no cargo); manifest keeps legacy fields for compatibility.
