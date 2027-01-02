# Credentials Phase Blueprint (v4.0.0)

This is the authoritative v4.0.0 blueprint for the `credentials` phase.

## Contract status (V4 upgrade)

- File: `scripts/phases/credentials/credentials.py`
- Manifest schema: `4` (`engine_min_version: 2.0.0`)
- Preserved: 25 capability IDs and 286 legacy action names.
- Added: 8 advanced chained actions -> **294 operations total**.
- Parsers registered: 25 parser IDs (every operation has parser, chain, output_contract, evidence_kind, risk/phase, input_bindings).
- Runtime emits `84n.phase.result.v1` + `outputs.json` (`84n.outputs.v1`) with parsed assets/findings, artifacts, step chain, and bound-output provenance.
- Input bindings resolve from `E84N_INPUT_BINDINGS` / `--input-bindings` / `--input-output`; the engine/UI shows only compatible saved outputs by source action and timestamp.
- Chain steps write step artifacts and pass output forward (`{prev}` / tmp/out artifact handoff).

## Accepted upstream outputs

- Kinds: `hashes`, `sessions`, `shares`, `loot`, `urls`, `usernames`, `emails`, `credentials`
- Source phases: `escalation`, `exploitation`, `recon`, `surface`, `lateral`

## Capabilities

`credentials.hash-identification`, `credentials.hash-cracking`, `credentials.ntlm-dump`, `credentials.smb-auth-spray`, `credentials.http-auth-brute`, `credentials.service-login-brute`, `credentials.kerberoast`, `credentials.wifi-handshake-crack`, `credentials.ssh-key-crack`, `credentials.zip-archive-crack`, `credentials.credential-dump-linux`, `credentials.windows-credential-sweep`, `credentials.keystores-cert-pull`, `credentials.browser-password-extract`, `credentials.secret-scan-filesystem`, `credentials.cloud-credential-probe`, `credentials.jwt-token-audit`, `credentials.database-cred-test`, `credentials.credential-reuse-test`, `credentials.wordlist-preparation`, `credentials.wireless-credential-audit`, `credentials.hash-extraction-pcap`, `credentials.login-autopwn`, `credentials.hash-crack-autopilot`, `credentials.credential-report`

## Advanced actions added

| Capability | Advanced action |
|---|---|
| `credentials.hash-cracking` | Credential Material Router |
| `credentials.credential-dump-linux` | Linux Harvest Ladder |
| `credentials.smb-auth-spray` | Lockout Aware Spray Matrix |
| `credentials.kerberoast` | Kerberos AD Credential Pipeline |
| `credentials.credential-reuse-test` | Credential Reuse Matrix |
| `credentials.secret-scan-filesystem` | Secret Ladder Scan |
| `credentials.cloud-credential-probe` | Cloud Metadata Credential Ladder |
| `credentials.credential-report` | Credential Provenance Report |

## Output processing / parsers

All operations emit compact normalized assets/findings with evidence refs; raw evidence is preserved. Phase parser IDs follow `*_json` naming. Downstream actions consume bound outputs through the UI output dropdown filtered by accepted kinds/source phase.

## Failure / fallback behavior

Missing provider binaries or failed chain steps record errors and continue; timeout classes map to the phase TIMEOUTS table; empty output still produces result/outputs envelopes for downstream inspection. External tools without binaries fall back to curl/openssl/bash/python probes where implemented.

## Evidence / tests run (2027-01-02)

- `python3 -m py_compile scripts/phases/credentials/credentials.py` PASS.
- `python3 scripts/phases/credentials/credentials.py --manifest` PASS: schema 4, 25 capabilities, 294 operations, 25 parsers, all chains present.
- `python3 scripts/phases/credentials/credentials.py --selftest` PASS.
- Fixture run produced valid `result.json` + `outputs.json` and bound-output provenance where applicable.
- Engine `cargo test` remains environment-blocked (no cargo); manifest keeps legacy fields for compatibility.
