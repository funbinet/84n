# Escalation Phase Blueprint (v4.0.0)

This is the authoritative v4.0.0 blueprint for the `escalation` phase.

## Contract status (V4 upgrade)

- File: `scripts/phases/escalation/escalation.py`
- Manifest schema: `4` (`engine_min_version: 2.0.0`)
- Preserved: 32 capability IDs and 376 legacy action names.
- Added: 8 advanced chained actions -> **384 operations total**.
- Parsers registered: 32 parser IDs (every operation has parser, chain, output_contract, evidence_kind, risk/phase, input_bindings).
- Runtime emits `84n.phase.result.v1` + `outputs.json` (`84n.outputs.v1`) with parsed assets/findings, artifacts, step chain, and bound-output provenance.
- Input bindings resolve from `E84N_INPUT_BINDINGS` / `--input-bindings` / `--input-output`; the engine/UI shows only compatible saved outputs by source action and timestamp.
- Chain steps write step artifacts and pass output forward (`{prev}` / tmp/out artifact handoff).

## Accepted upstream outputs

- Kinds: `sessions`, `credentials`, `hosts`, `ports`, `loot`, `root_proof`, `exploit_candidates`
- Source phases: `exploitation`, `credentials`, `lateral`, `recon`, `surface`

## Capabilities

`escalation.suid-hunting`, `escalation.sudo-misconfig`, `escalation.cron-abuse`, `escalation.service-exploit`, `escalation.path-hijack`, `escalation.capability-abuse`, `escalation.kernel-exploit`, `escalation.container-escape`, `escalation.password-harvest`, `escalation.ssh-key-harvest`, `escalation.windows-service-hijack`, `escalation.token-impersonation`, `escalation.writable-file-abuse`, `escalation.environment-leak`, `escalation.nfs-squash`, `escalation.smb-share-privilege`, `escalation.database-cred-exfil`, `escalation.web-root-write`, `escalation.log-poisoning`, `escalation.dns-zone-privilege`, `escalation.git-repo-privilege`, `escalation.kerberos-privilege`, `escalation.privilege-audit`, `escalation.remote-code-exec`, `escalation.credential-spray`, `escalation.adcs-abuse`, `escalation.local-enum`, `escalation.mysql-escalation`, `escalation.mssql-escalation`, `escalation.shell-upgrade`, `escalation.proof-capture`, `escalation.escalation-report`

## Advanced actions added

| Capability | Advanced action |
|---|---|
| `escalation.privilege-audit` | Host Triage Score Engine |
| `escalation.suid-hunting` | GTFOBins SUID Ladder |
| `escalation.sudo-misconfig` | Sudo Vector Ladder |
| `escalation.kernel-exploit` | Kernel CVE Ladder |
| `escalation.cron-abuse` | Cron Writable Chain |
| `escalation.container-escape` | Container Escape Ladder |
| `escalation.adcs-abuse` | ADCS ESC Ladder |
| `escalation.proof-capture` | Proof First Escalation Packager |

## Output processing / parsers

All operations emit compact normalized assets/findings with evidence refs; raw evidence is preserved. Phase parser IDs follow `*_json` naming. Downstream actions consume bound outputs through the UI output dropdown filtered by accepted kinds/source phase.

## Failure / fallback behavior

Missing provider binaries or failed chain steps record errors and continue; timeout classes map to the phase TIMEOUTS table; empty output still produces result/outputs envelopes for downstream inspection. External tools without binaries fall back to curl/openssl/bash/python probes where implemented.

## Evidence / tests run (2027-01-02)

- `python3 -m py_compile scripts/phases/escalation/escalation.py` PASS.
- `python3 scripts/phases/escalation/escalation.py --manifest` PASS: schema 4, 32 capabilities, 384 operations, 32 parsers, all chains present.
- `python3 scripts/phases/escalation/escalation.py --selftest` PASS.
- Fixture run produced valid `result.json` + `outputs.json` and bound-output provenance where applicable.
- Engine `cargo test` remains environment-blocked (no cargo); manifest keeps legacy fields for compatibility.
