# Blueprint 22 - Capability Authoring

## Contract
- Capability manifest declares id, phase, risk, inputs, outputs, artifacts, parser, timeout, egress class, idempotency, prerequisites.
- Phase scripts remain load-bearing; new capabilities added via ticketed, versioned manifests.
- Deterministic parser/output schema required; noisy raw output stored as evidence.

## Rules
- No runtime package install; tools declared in image manifest.
- Argv-first execution; shell only inside reviewed script files with strict quoting.
- Every capability has fixture test and expected normalized output.
- Deprecations follow Blueprint 24.

## Acceptance
- New capability passes manifest schema, parser fixtures, and dry-run.
