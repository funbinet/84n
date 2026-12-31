# Blueprint 21 - AI Operator

## Modes
- Manual, Assist, Autopilot (gated). Dry-run available in all modes.

## Provider config
- User-supplied: OpenAI-compatible, Anthropic-compatible, Ollama, llama.cpp, vLLM endpoint/key.
- Per-session model, token budget, cost cap, temperature/limits.

## Tool-call contract
- Typed tools only: dossier/graph read, plan, run phase, fetch run, propose action, request approval.
- No raw shell. Args schema-validated. Policy engine checks scope, egress, role, approval.
- Streaming transcript with tool inputs/outputs/redactions.

## Prompt-injection defenses
- Target content treated as untrusted data.
- System/tool policy precedence over model/user content.
- Secret values never placed in model context.
- High-risk actions require human approval unless explicitly policy-enabled.

## Acceptance
- Injection fixture cannot escalate privileges or run unapproved action.
- Token/cost caps stop execution.
