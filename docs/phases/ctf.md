# CTF Phase Blueprint (v4.0.0)

This is the authoritative v4.0.0 blueprint for the `ctf` phase.

## Contract status (V4 upgrade)

- File: `scripts/phases/ctf/ctf.py`
- Manifest schema: `4` (`engine_min_version: 2.0.0`)
- Preserved: 15 capability IDs and 291 legacy action names.
- Added: 10 advanced chained actions -> **301 operations total**.
- Parsers registered: 16 parser IDs (every operation has parser, chain, output_contract, evidence_kind, risk/phase, input_bindings).
- Runtime emits `84n.phase.result.v1` + `outputs.json` (`84n.outputs.v1`) with parsed assets/findings, artifacts, step chain, and bound-output provenance.
- Input bindings resolve from `E84N_INPUT_BINDINGS` / `--input-bindings` / `--input-output`; the engine/UI shows only compatible saved outputs by source action and timestamp.
- Chain steps write step artifacts and pass output forward (`{prev}` / tmp/out artifact handoff).

## CTF solver upgrades

- Solver already has hypothesis/flag candidate/validation engine; v4 adds schema 4 manifest contract, 10 new advanced chained flag-hunt actions, structured result envelope/outputs.json, output bindings, and short-flag min_len fix.

## Capabilities

`ctf.web-flag-hunt`, `ctf.crypto-flag-hunt`, `ctf.forensics-flag-hunt`, `ctf.stego-flag-hunt`, `ctf.reverse-flag-hunt`, `ctf.pwn-flag-hunt`, `ctf.osint-flag-hunt`, `ctf.network-flag-hunt`, `ctf.misc-flag-hunt`, `ctf.mobile-flag-hunt`, `ctf.blockchain-flag-hunt`, `ctf.hardware-flag-hunt`, `ctf.cloud-flag-hunt`, `ctf.jail-flag-hunt`, `ctf.auto-flag-hunt`

## Advanced actions added

| Capability | Advanced action |
|---|---|
| `ctf.web-flag-hunt` | Flag Grammar Source Ladder |
| `ctf.crypto-flag-hunt` | Decoding Ladder |
| `ctf.forensics-flag-hunt` | Timeline Carve Ladder |
| `ctf.stego-flag-hunt` | Multi Layer Stego Ladder |
| `ctf.reverse-flag-hunt` | Symbolic String Ladder |
| `ctf.pwn-flag-hunt` | Pwn Exploit Ladder |
| `ctf.osint-flag-hunt` | History Secret Ladder |
| `ctf.network-flag-hunt` | Pcap Stream Ladder |
| `ctf.misc-flag-hunt` | Archive Decode Ladder |
| `ctf.auto-flag-hunt` | Auto Flag Validation Ladder |

## Output processing / parsers

All operations emit compact normalized assets/findings with evidence refs; raw evidence is preserved. Phase parser IDs follow `*_json` naming. Downstream actions consume bound outputs through the UI output dropdown filtered by accepted kinds/source phase.

## Failure / fallback behavior

Missing provider binaries or failed chain steps record errors and continue; timeout classes map to the phase TIMEOUTS table; empty output still produces result/outputs envelopes for downstream inspection. External tools without binaries fall back to curl/openssl/bash/python probes where implemented.

## Evidence / tests run (2027-01-02)

- `python3 -m py_compile scripts/phases/ctf/ctf.py` PASS.
- `python3 scripts/phases/ctf/ctf.py --manifest` PASS: schema 4, 15 capabilities, 301 operations, 16 parsers, all chains present.
- `python3 scripts/phases/ctf/ctf.py selftest` PASS: capabilities=15 operations=301 failures=0.
- Single-op fixture ran and emitted `result.json` (`flag_candidates`) + `outputs.json`.
- Engine `cargo test` remains environment-blocked (no cargo); manifest keeps legacy fields for compatibility.
