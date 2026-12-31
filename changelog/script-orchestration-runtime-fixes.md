# Script Orchestration Runtime Fixes

## Summary
- Fixed run planning/execution mismatches for script-orchestrated phase actions.
- Normalized input aliasing so actions requiring `target` accept manifest-provided keys (`domain`/`url`/`ip`/host/username/hash) and avoid false missing-input/placeholder failures.
- Resolved phase script binary paths like `phases/<phase>/<phase>.py` from configured scripts/phases dirs.
- Injected stable run environment aliases for shell/script actions (`E84N_RUN_DIR`, `OUTDIR`, `DIR`, absolute `LOG`, `R/URL/DOMAIN`, `FLAG_FORMAT/FORMAT`) to prevent empty-path/log and arg-handling failures.
- Kept unresolved dispatch-placeholder detection while ignoring non-input shell/template tokens (`{artifacts}`, `{wl}`, `{tmp}`).

## Verification
- `cargo build -p e84n-api --manifest-path engine/Cargo.toml`
- `npm run build` (ui)
- Live API smoke: plan+execute `recon.scope-intake` (ok), `credentials.hash-identification` with `hash` only (no placeholder/missing-input failure), `ctf.web-flag-hunt` (executes; no missing-input/log-path failure).
