# Blueprint 13 - Target Normalization

## Purpose
Convert operator input (domain, URL, IP, CIDR, ASN, host:port, file scope) into canonical target records before orchestration.

## v1.5.0 gap
- Inputs are per-capability strings with no canonical target entity (`engine/crates/e84n-core/src/dispatch.rs` resolves placeholders only).
- No scope policy or dedupe across runs.

## v2.0.0 contract
- `normalize_target(input) -> {target_id, kind, canonical, scope_rules, valid}`.
- Canonical kinds: `domain`, `subdomain`, `url`, `ipv4`, `ipv6`, `cidr`, `asn`, `service`.
- Store raw input + normalized form in `targets`/`resolutions`.
- Scope enforcement is mandatory before any active phase.

## Rules
- Lowercase DNS, IDNA/punycode normalize, strip trivial URL fragments.
- Preserve original input as evidence.
- Reject ambiguous/private-scope expansions unless explicitly allowed by policy.
- Emit graph nodes/edges for derived resolutions.

## Acceptance
- Unit tests for all input kinds and invalid cases.
- Resolver output deterministic for same input/scope policy.
