# CTF Phase Blueprint

> Source of truth for the CTF phase (catalog + runtime behavior). Action-by-action, no capability/action removals.  
> Output processing/harvest is global in 84N; this blueprint explains how CTF actions use it.

## Overview

- Phase: `ctf` (Capture The Flag)
- Capabilities: 15
- Actions: 322
- Execution model: per-action run (selected operation only), argv-only, raw evidence preserved.
- Goal: move from challenge intake to evidence/flag with minimal friction and reliable run records.

## Workflow (operator)

1. **Intake/Triage**: identify challenge type (web/pwn/rev/crypto/forensics/stego/mobile/cloud/AD/network/misc).
2. **Quick sweep**: run a chain action first when available (5-in-1 style) to gather high-signal evidence.
3. **Focused action**: run specific actions based on evidence (decode/crack/disassemble/probe/extract).
4. **Harvest/validate**: inspect processed output (findings/assets/flag candidates) and confirm in raw output.
5. **Preserve evidence**: save/export run artifacts; keep raw logs and processed summary.

## Global input/output/artifact rules

- Inputs are validated before execution; required inputs must be set.
- Raw stdout/stderr are always captured as run artifacts (`raw/`).
- Processed output is derived (summary/findings/assets/meaningful lines/flag candidates) and may be edited in Run Detail; raw remains immutable.
- Global harvest/parsers normalize common assets (URLs, IPs, domains, hosts, ports/services, emails, CVEs) and flag-like candidates.
- If a run fails/times out, check failure reason and stderr; rerun with corrected input or narrower scope.

## Capability index

| Capability | Label | Actions | Summary |
|---|---|---:|---|
| `ctf.web-app-security` | WEB APP SECURITY | 28 | Challenge web targets: content discovery, parameter fuzzing, injection probes and flag extraction |
| `ctf.network-recon-service` | NETWORK RECON | 25 | Challenge network targets: port discovery, service identification and protocol probing |
| `ctf.active-directory` | ACTIVE DIRECTORY | 22 | Challenge directory targets: anonymous enumeration, kerberos abuse and credential extraction |
| `ctf.mobile-app-security` | MOBILE APP SECURITY | 24 | Challenge mobile packages: static analysis, manifest disassembly and embedded flag hunting |
| `ctf.cloud-security` | CLOUD SECURITY | 20 | Challenge cloud environments: cli enumeration, posture scans and exposed-secret hunting |
| `ctf.reverse-engineering` | REVERSE ENGINEERING | 25 | Challenge binaries: structure inspection, disassembly and embedded-string analysis |
| `ctf.binary-exploitation` | BINARY EXPLOITATION | 21 | Challenge pwn targets: protection checks, gadget harvesting, offset discovery and exploit crafting |
| `ctf.network-forensics` | NETWORK FORENSICS | 19 | Challenge packet captures: protocol dissection, stream reassembly and credential recovery |
| `ctf.digital-forensics` | DIGITAL FORENSICS | 30 | Challenge disk and memory images: volume carving, file recovery, registry and artifact analysis |
| `ctf.cryptography` | CRYPTO CHALLENGES | 19 | Challenge crypto material: encoding layers, hash cracking, cipher analysis and token decoding |
| `ctf.steganography` | STEGO ANALYSIS | 18 | Challenge media files: steganography extraction, metadata sweep and embedded payload carving |
| `ctf.privilege-escalation` | PRIVILEGE ESCALATION | 19 | Challenge host footholds: suid hunting, capability audit, cron and permission misconfiguration analysis |
| `ctf.wireless-iot` | WIRELESS IOT | 20 | Challenge wireless targets: capture analysis, handshake cracking and bluetooth enumeration |
| `ctf.scripting-misc` | SCRIPTING MISC | 27 | Challenge odds and ends: encoding ladders, archive layers, sql archaeology and file identification |
| `ctf.flag-scanning` | FLAG SCANNING | 5 | Hunt the flag across finished runs: sweep recorded raw evidence for the flag value, its bare prefix, and any flag-shaped string |

## Capability: WEB APP SECURITY (`ctf.web-app-security`)

**Summary:** Challenge web targets: content discovery, parameter fuzzing, injection probes and flag extraction

- Risk: `R1`
- Noise: `silent`
- Default timeout: `900s`
- Default parser: `lines`
- Actions: `28`

### When to use

Use this capability when the challenge matches **WEB APP SECURITY** workflows. Start with chain/quick actions when present, then run focused actions based on the evidence.

### Inputs (capability-level)

- `flag_format` (ctf_flag_format, optional)
- `target` (url, required)

### Actions (action-by-action)

#### Action 1: Content Discovery

- Provider: `gobuster`
- Operation ID (index): `0`
- Timeout: `180s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
gobuster []
```

**What it does**

Uses `gobuster` for content/path discovery to find hidden endpoints, files, or challenge routes.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 2: Big Wordlist Discovery

- Provider: `gobuster`
- Operation ID (index): `1`
- Timeout: `180s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
gobuster []
```

**What it does**

Uses `gobuster` for content/path discovery to find hidden endpoints, files, or challenge routes.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 3: Virtual Host Enum

- Provider: `gobuster`
- Operation ID (index): `2`
- Timeout: `180s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
gobuster []
```

**What it does**

Uses `gobuster` for content/path discovery to find hidden endpoints, files, or challenge routes.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 4: Path Fuzz

- Provider: `ffuf`
- Operation ID (index): `3`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
ffuf []
```

**What it does**

Uses `ffuf` for content/path discovery to find hidden endpoints, files, or challenge routes.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 5: Parameter Fuzz

- Provider: `ffuf`
- Operation ID (index): `4`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
ffuf []
```

**What it does**

Uses `ffuf` for content/path discovery to find hidden endpoints, files, or challenge routes.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 6: Recursive Discovery

- Provider: `feroxbuster`
- Operation ID (index): `5`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
feroxbuster []
```

**What it does**

Uses `feroxbuster` for content/path discovery to find hidden endpoints, files, or challenge routes.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 7: Baseline Crawl

- Provider: `dirb`
- Operation ID (index): `6`
- Timeout: `180s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
dirb []
```

**What it does**

Uses `dirb` for content/path discovery to find hidden endpoints, files, or challenge routes.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 8: Quiet Dir Scan

- Provider: `dirsearch`
- Operation ID (index): `7`
- Timeout: `180s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
dirsearch []
```

**What it does**

Uses `dirsearch` for content/path discovery to find hidden endpoints, files, or challenge routes.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 9: Extension Sweep

- Provider: `dirsearch`
- Operation ID (index): `8`
- Timeout: `180s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
dirsearch []
```

**What it does**

Uses `dirsearch` for content/path discovery to find hidden endpoints, files, or challenge routes.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 10: Baseline Scan

- Provider: `nikto`
- Operation ID (index): `9`
- Timeout: `360s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
nikto []
```

**What it does**

Uses `nikto` to probe the web target, inspect behavior/headers/technology, and collect actionable HTTP evidence.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 11: Fingerprint

- Provider: `whatweb`
- Operation ID (index): `10`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
whatweb []
```

**What it does**

Uses `whatweb` to probe the web target, inspect behavior/headers/technology, and collect actionable HTTP evidence.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 12: WordPress Enum

- Provider: `wpscan`
- Operation ID (index): `11`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
wpscan []
```

**What it does**

Executes `wpscan` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 13: Template Scan

- Provider: `nuclei`
- Operation ID (index): `12`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
nuclei []
```

**What it does**

Executes `nuclei` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 14: Hidden Param Discovery

- Provider: `arjun`
- Operation ID (index): `13`
- Timeout: `180s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
arjun []
```

**What it does**

Executes `arjun` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 15: WAF Detect

- Provider: `wafw00f`
- Operation ID (index): `14`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
wafw00f []
```

**What it does**

Executes `wafw00f` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 16: File Extension Fuzz

- Provider: `wfuzz`
- Operation ID (index): `15`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
wfuzz []
```

**What it does**

Executes `wfuzz` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 17: Hidden Parameter Fuzz

- Provider: `x8`
- Operation ID (index): `16`
- Timeout: `180s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
x8 []
```

**What it does**

Executes `x8` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 18: Light Vulnerability Scan

- Provider: `wapiti`
- Operation ID (index): `17`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
wapiti []
```

**What it does**

Executes `wapiti` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 19: Tech Probe

- Provider: `httpx-pd`
- Operation ID (index): `18`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
httpx-pd []
```

**What it does**

Executes `httpx-pd` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 20: Discovered Path Probe

- Provider: `httpx-pd`
- Operation ID (index): `19`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
httpx-pd []
```

**What it does**

Executes `httpx-pd` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 21: Header Recon

- Provider: `curl`
- Operation ID (index): `20`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
curl []
```

**What it does**

Uses `curl` to probe the web target, inspect behavior/headers/technology, and collect actionable HTTP evidence.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 22: Robots And Sitemap

- Provider: `curl`
- Operation ID (index): `21`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
curl []
```

**What it does**

Uses `curl` to probe the web target, inspect behavior/headers/technology, and collect actionable HTTP evidence.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 23: Passive Injection Probe

- Provider: `sqlmap`
- Operation ID (index): `22`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
sqlmap []
```

**What it does**

Executes `sqlmap` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 24: OS Command Injection Probe

- Provider: `commix`
- Operation ID (index): `23`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
commix []
```

**What it does**

Executes `commix` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 25: Reflected XSS Crawl

- Provider: `xsstrike`
- Operation ID (index): `24`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
xsstrike []
```

**What it does**

Executes `xsstrike` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 26: Discovered Url Extract

- Provider: `grep`
- Operation ID (index): `25`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
grep []
```

**What it does**

Searches files/output with `grep` for flag patterns, secrets, or high-signal strings.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 27: Backup Path Sweep

- Provider: `grep`
- Operation ID (index): `26`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
grep []
```

**What it does**

Searches files/output with `grep` for flag patterns, secrets, or high-signal strings.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 28: Web Quick Sweep Chain

- Provider: `python3`
- Operation ID (index): `27`
- Timeout: `180s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
python3 []
```

**What it does**

Runs a multi-step CTF triage workflow using `python3`. It executes ordered checks, continues on non-fatal step failures, and prints a consolidated per-step report for fast decision-making.

**Inputs/defaults**

- `target` (url, required) — Target URL

**Expected output / how to interpret**

Review each step status (ok/fail/missing_tool/timeout), then focus on the first successful step that produced evidence. Use raw output for full details and processed output for summary/flags.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Take the most promising evidence from the chain and run a focused follow-up action (specific decoder/cracker/extractor/service probe) on that artifact or target.

## Capability: NETWORK RECON (`ctf.network-recon-service`)

**Summary:** Challenge network targets: port discovery, service identification and protocol probing

- Risk: `R1`
- Noise: `silent`
- Default timeout: `900s`
- Default parser: `lines`
- Actions: `25`

### When to use

Use this capability when the challenge matches **NETWORK RECON** workflows. Start with chain/quick actions when present, then run focused actions based on the evidence.

### Inputs (capability-level)

- `flag_format` (ctf_flag_format, optional)
- `target` (target, required)
- `port` (port, optional, default=`80`)
- `ports` (ports, optional, default=`1-1000`)
- `domain` (domain, optional)

### Actions (action-by-action)

#### Action 1: Top Ports Service Scan

- Provider: `nmap`
- Operation ID (index): `0`
- Timeout: `240s`
- Output parser: `nmap`
- Stage: `1`

**Command template (argv):**
```text
nmap []
```

**What it does**

Performs network discovery/enumeration with `nmap` to identify reachable services and exposure relevant to the challenge.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Look for open ports, service versions, and script findings. Prioritize unusual ports and exposed services for follow-up actions.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 2: Full Range Service Scan

- Provider: `nmap`
- Operation ID (index): `1`
- Timeout: `1200s`
- Output parser: `nmap`
- Stage: `2`

**Command template (argv):**
```text
nmap []
```

**What it does**

Performs network discovery/enumeration with `nmap` to identify reachable services and exposure relevant to the challenge.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Look for open ports, service versions, and script findings. Prioritize unusual ports and exposed services for follow-up actions.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 3: Default Script Scan

- Provider: `nmap`
- Operation ID (index): `2`
- Timeout: `240s`
- Output parser: `nmap`
- Stage: `2`

**Command template (argv):**
```text
nmap []
```

**What it does**

Performs network discovery/enumeration with `nmap` to identify reachable services and exposure relevant to the challenge.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Look for open ports, service versions, and script findings. Prioritize unusual ports and exposed services for follow-up actions.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 4: Udp Top Ports

- Provider: `nmap`
- Operation ID (index): `3`
- Timeout: `240s`
- Output parser: `nmap`
- Stage: `2`

**Command template (argv):**
```text
nmap []
```

**What it does**

Performs network discovery/enumeration with `nmap` to identify reachable services and exposure relevant to the challenge.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Look for open ports, service versions, and script findings. Prioritize unusual ports and exposed services for follow-up actions.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 5: Fast Port Sweep

- Provider: `masscan`
- Operation ID (index): `4`
- Timeout: `180s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
masscan []
```

**What it does**

Performs network discovery/enumeration with `masscan` to identify reachable services and exposure relevant to the challenge.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 6: Quick Port Sweep

- Provider: `rustscan`
- Operation ID (index): `5`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
rustscan []
```

**What it does**

Performs network discovery/enumeration with `rustscan` to identify reachable services and exposure relevant to the challenge.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 7: Port Probe

- Provider: `naabu`
- Operation ID (index): `6`
- Timeout: `180s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
naabu []
```

**What it does**

Performs network discovery/enumeration with `naabu` to identify reachable services and exposure relevant to the challenge.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 8: Banner Grab

- Provider: `amap`
- Operation ID (index): `7`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
amap []
```

**What it does**

Executes `amap` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 9: Share Inventory

- Provider: `smbmap`
- Operation ID (index): `8`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
smbmap []
```

**What it does**

Executes `smbmap` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 10: Baseline Enum

- Provider: `enum4linux-ng`
- Operation ID (index): `9`
- Timeout: `180s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
enum4linux-ng []
```

**What it does**

Executes `enum4linux-ng` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 11: Anonymous Share List

- Provider: `smbclient`
- Operation ID (index): `10`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
smbclient []
```

**What it does**

Executes `smbclient` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 12: Anonymous User Enum

- Provider: `rpcclient`
- Operation ID (index): `11`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
rpcclient []
```

**What it does**

Executes `rpcclient` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 13: Snmp Community Sweep

- Provider: `onesixtyone`
- Operation ID (index): `12`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
onesixtyone []
```

**What it does**

Executes `onesixtyone` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 14: System Walk

- Provider: `snmpwalk`
- Operation ID (index): `13`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
snmpwalk []
```

**What it does**

Executes `snmpwalk` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 15: Reverse Dns

- Provider: `dig`
- Operation ID (index): `14`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
dig []
```

**What it does**

Executes `dig` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 16: Tls Audit

- Provider: `testssl`
- Operation ID (index): `15`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
testssl []
```

**What it does**

Executes `testssl` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 17: Cipher Enum

- Provider: `sslscan`
- Operation ID (index): `16`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
sslscan []
```

**What it does**

Executes `sslscan` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 18: Port Ping

- Provider: `hping3`
- Operation ID (index): `17`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
hping3 []
```

**What it does**

Executes `hping3` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 19: Banner Grab

- Provider: `ncat`
- Operation ID (index): `18`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
ncat []
```

**What it does**

Executes `ncat` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 20: Http Probe

- Provider: `httpx-pd`
- Operation ID (index): `19`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
httpx-pd []
```

**What it does**

Executes `httpx-pd` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 21: Http Header Recon

- Provider: `curl`
- Operation ID (index): `20`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
curl []
```

**What it does**

Uses `curl` to probe the web target, inspect behavior/headers/technology, and collect actionable HTTP evidence.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 22: Service Fingerprint

- Provider: `whatweb`
- Operation ID (index): `21`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
whatweb []
```

**What it does**

Uses `whatweb` to probe the web target, inspect behavior/headers/technology, and collect actionable HTTP evidence.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 23: Open Service Extract

- Provider: `grep`
- Operation ID (index): `22`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
grep []
```

**What it does**

Searches files/output with `grep` for flag patterns, secrets, or high-signal strings.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 24: Version Banner Extract

- Provider: `grep`
- Operation ID (index): `23`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
grep []
```

**What it does**

Searches files/output with `grep` for flag patterns, secrets, or high-signal strings.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 25: Network Quick Sweep Chain

- Provider: `python3`
- Operation ID (index): `24`
- Timeout: `420s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
python3 []
```

**What it does**

Runs a multi-step CTF triage workflow using `python3`. It executes ordered checks, continues on non-fatal step failures, and prints a consolidated per-step report for fast decision-making.

**Inputs/defaults**

- `target` (target, required) — Target host/IP

**Expected output / how to interpret**

Review each step status (ok/fail/missing_tool/timeout), then focus on the first successful step that produced evidence. Use raw output for full details and processed output for summary/flags.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Take the most promising evidence from the chain and run a focused follow-up action (specific decoder/cracker/extractor/service probe) on that artifact or target.

## Capability: ACTIVE DIRECTORY (`ctf.active-directory`)

**Summary:** Challenge directory targets: anonymous enumeration, kerberos abuse and credential extraction

- Risk: `R1`
- Noise: `silent`
- Default timeout: `900s`
- Default parser: `lines`
- Actions: `22`

### When to use

Use this capability when the challenge matches **ACTIVE DIRECTORY** workflows. Start with chain/quick actions when present, then run focused actions based on the evidence.

### Inputs (capability-level)

- `flag_format` (ctf_flag_format, optional)
- `target` (target, required)
- `domain` (domain, required)
- `username` (username, optional)
- `password` (password, optional)
- `pfx_file` (file, optional)

### Actions (action-by-action)

#### Action 1: Smb Baseline

- Provider: `nxc`
- Operation ID (index): `0`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
nxc []
```

**What it does**

Executes `nxc` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 2: Share Enum

- Provider: `nxc`
- Operation ID (index): `1`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
nxc []
```

**What it does**

Executes `nxc` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 3: User Enum

- Provider: `nxc`
- Operation ID (index): `2`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
nxc []
```

**What it does**

Executes `nxc` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 4: Rid Cycling

- Provider: `nxc`
- Operation ID (index): `3`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
nxc []
```

**What it does**

Executes `nxc` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 5: Password Spray

- Provider: `nxc`
- Operation ID (index): `4`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
nxc []
```

**What it does**

Executes `nxc` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 6: Baseline Enum

- Provider: `enum4linux-ng`
- Operation ID (index): `5`
- Timeout: `180s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
enum4linux-ng []
```

**What it does**

Executes `enum4linux-ng` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 7: Share Permissions

- Provider: `smbmap`
- Operation ID (index): `6`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
smbmap []
```

**What it does**

Executes `smbmap` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 8: Anonymous Share List

- Provider: `smbclient`
- Operation ID (index): `7`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
smbclient []
```

**What it does**

Executes `smbclient` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 9: Domain User Enum

- Provider: `rpcclient`
- Operation ID (index): `8`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
rpcclient []
```

**What it does**

Executes `rpcclient` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 10: Endpoint Mapper Dump

- Provider: `rpcdump.py`
- Operation ID (index): `9`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
rpcdump.py []
```

**What it does**

Executes `rpcdump.py` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 11: Anonymous User Pull

- Provider: `GetADUsers.py`
- Operation ID (index): `10`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
GetADUsers.py []
```

**What it does**

Executes `GetADUsers.py` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 12: Rid Cycling

- Provider: `lookupsid.py`
- Operation ID (index): `11`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
lookupsid.py []
```

**What it does**

Executes `lookupsid.py` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 13: Asrep Roast

- Provider: `GetNPUsers.py`
- Operation ID (index): `12`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
GetNPUsers.py []
```

**What it does**

Executes `GetNPUsers.py` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 14: Kerberoast Request

- Provider: `GetUserSPNs.py`
- Operation ID (index): `13`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
GetUserSPNs.py []
```

**What it does**

Executes `GetUserSPNs.py` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 15: Remote Credential Dump

- Provider: `secretsdump.py`
- Operation ID (index): `14`
- Timeout: `180s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
secretsdump.py []
```

**What it does**

Executes `secretsdump.py` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 16: Cert Template Find

- Provider: `certipy`
- Operation ID (index): `15`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
certipy []
```

**What it does**

Executes `certipy` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 17: Certificate Auth

- Provider: `certipy`
- Operation ID (index): `16`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
certipy []
```

**What it does**

Executes `certipy` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 18: Smoke Credential Check

- Provider: `evil-winrm`
- Operation ID (index): `17`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
evil-winrm []
```

**What it does**

Executes `evil-winrm` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 19: Service Shell Attempt

- Provider: `psexec.py`
- Operation ID (index): `18`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
psexec.py []
```

**What it does**

Executes `psexec.py` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 20: Wmic Command Check

- Provider: `wmiexec.py`
- Operation ID (index): `19`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
wmiexec.py []
```

**What it does**

Executes `wmiexec.py` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 21: Credential artefact Sweep

- Provider: `grep`
- Operation ID (index): `20`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
grep []
```

**What it does**

Searches files/output with `grep` for flag patterns, secrets, or high-signal strings.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 22: AD Quick Check Chain

- Provider: `python3`
- Operation ID (index): `21`
- Timeout: `240s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
python3 []
```

**What it does**

Runs a multi-step CTF triage workflow using `python3`. It executes ordered checks, continues on non-fatal step failures, and prints a consolidated per-step report for fast decision-making.

**Inputs/defaults**

- `target` (target, required) — Domain controller / target host

**Expected output / how to interpret**

Review each step status (ok/fail/missing_tool/timeout), then focus on the first successful step that produced evidence. Use raw output for full details and processed output for summary/flags.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Take the most promising evidence from the chain and run a focused follow-up action (specific decoder/cracker/extractor/service probe) on that artifact or target.

## Capability: MOBILE APP SECURITY (`ctf.mobile-app-security`)

**Summary:** Challenge mobile packages: static analysis, manifest disassembly and embedded flag hunting

- Risk: `R1`
- Noise: `silent`
- Default timeout: `900s`
- Default parser: `lines`
- Actions: `24`

### When to use

Use this capability when the challenge matches **MOBILE APP SECURITY** workflows. Start with chain/quick actions when present, then run focused actions based on the evidence.

### Inputs (capability-level)

- `flag_format` (ctf_flag_format, optional)
- `apk_file` (file, required)

### Actions (action-by-action)

#### Action 1: Source Decompile

- Provider: `jadx`
- Operation ID (index): `0`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
jadx []
```

**What it does**

Executes `jadx` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 2: Resource Decode

- Provider: `apktool`
- Operation ID (index): `1`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
apktool []
```

**What it does**

Executes `apktool` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 3: Package Dump

- Provider: `aapt`
- Operation ID (index): `2`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
aapt []
```

**What it does**

Executes `aapt` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 4: Manifest Xml

- Provider: `aapt`
- Operation ID (index): `3`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
aapt []
```

**What it does**

Executes `aapt` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 5: Packer Detection

- Provider: `apkid`
- Operation ID (index): `4`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
apkid []
```

**What it does**

Executes `apkid` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 6: Permission Analysis

- Provider: `androguard`
- Operation ID (index): `5`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
androguard []
```

**What it does**

Executes `androguard` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 7: Class List

- Provider: `androguard`
- Operation ID (index): `6`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
androguard []
```

**What it does**

Executes `androguard` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 8: Dex To Jar

- Provider: `d2j-dex2jar`
- Operation ID (index): `7`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
d2j-dex2jar []
```

**What it does**

Executes `d2j-dex2jar` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 9: Signature Verify

- Provider: `apksigner`
- Operation ID (index): `8`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
apksigner []
```

**What it does**

Executes `apksigner` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 10: Certificate Print

- Provider: `keytool`
- Operation ID (index): `9`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
keytool []
```

**What it does**

Executes `keytool` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 11: Entry List

- Provider: `unzip`
- Operation ID (index): `10`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
unzip []
```

**What it does**

Executes `unzip` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 12: Assets Extract

- Provider: `unzip`
- Operation ID (index): `11`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
unzip []
```

**What it does**

Executes `unzip` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 13: Dex String Sweep

- Provider: `strings`
- Operation ID (index): `12`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
strings []
```

**What it does**

Performs static artifact analysis with `strings` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 14: Resource Metadata

- Provider: `exiftool`
- Operation ID (index): `13`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
exiftool []
```

**What it does**

Performs static artifact analysis with `exiftool` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 15: Extracted Metadata Sweep

- Provider: `exiftool`
- Operation ID (index): `14`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
exiftool []
```

**What it does**

Performs static artifact analysis with `exiftool` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 16: Patch apk For Frida

- Provider: `objection`
- Operation ID (index): `15`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
objection []
```

**What it does**

Executes `objection` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 17: Attached Device List

- Provider: `frida-ps`
- Operation ID (index): `16`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
frida-ps []
```

**What it does**

Executes `frida-ps` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 18: Connected Devices

- Provider: `adb`
- Operation ID (index): `17`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
adb []
```

**What it does**

Executes `adb` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 19: Install Challenge Apk

- Provider: `adb`
- Operation ID (index): `18`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
adb []
```

**What it does**

Executes `adb` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 20: Archive Content List

- Provider: `7z`
- Operation ID (index): `19`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
7z []
```

**What it does**

Executes `7z` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 21: Embedded Data Scan

- Provider: `binwalk`
- Operation ID (index): `20`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
binwalk []
```

**What it does**

Performs static artifact analysis with `binwalk` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 22: Extracted Tree Listing

- Provider: `ls`
- Operation ID (index): `21`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
ls []
```

**What it does**

Executes `ls` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 23: Embedded Secret Sweep

- Provider: `grep`
- Operation ID (index): `22`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
grep []
```

**What it does**

Searches files/output with `grep` for flag patterns, secrets, or high-signal strings.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 24: Mobile APK Triage Chain

- Provider: `python3`
- Operation ID (index): `23`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
python3 []
```

**What it does**

Runs a multi-step CTF triage workflow using `python3`. It executes ordered checks, continues on non-fatal step failures, and prints a consolidated per-step report for fast decision-making.

**Inputs/defaults**

- `apk_file` (file, required) — APK file to triage

**Expected output / how to interpret**

Review each step status (ok/fail/missing_tool/timeout), then focus on the first successful step that produced evidence. Use raw output for full details and processed output for summary/flags.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Take the most promising evidence from the chain and run a focused follow-up action (specific decoder/cracker/extractor/service probe) on that artifact or target.

## Capability: CLOUD SECURITY (`ctf.cloud-security`)

**Summary:** Challenge cloud environments: cli enumeration, posture scans and exposed-secret hunting

- Risk: `R1`
- Noise: `silent`
- Default timeout: `900s`
- Default parser: `json`
- Actions: `20`

### When to use

Use this capability when the challenge matches **CLOUD SECURITY** workflows. Start with chain/quick actions when present, then run focused actions based on the evidence.

### Inputs (capability-level)

- `flag_format` (ctf_flag_format, optional)
- `cloud_profile` (cloud_profile, optional, default=`default`)
- `target` (target, optional)
- `policy_file` (file, optional)
- `iac_dir` (path, optional)

### Actions (action-by-action)

#### Action 1: Sts Caller Identity

- Provider: `aws`
- Operation ID (index): `0`
- Timeout: `60s`
- Output parser: `json`
- Stage: `1`

**Command template (argv):**
```text
aws []
```

**What it does**

Executes `aws` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 2: List S3 Buckets

- Provider: `aws`
- Operation ID (index): `1`
- Timeout: `60s`
- Output parser: `json`
- Stage: `1`

**Command template (argv):**
```text
aws []
```

**What it does**

Executes `aws` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 3: List Iam Users

- Provider: `aws`
- Operation ID (index): `2`
- Timeout: `60s`
- Output parser: `json`
- Stage: `2`

**Command template (argv):**
```text
aws []
```

**What it does**

Executes `aws` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 4: Account Show

- Provider: `az`
- Operation ID (index): `3`
- Timeout: `60s`
- Output parser: `json`
- Stage: `1`

**Command template (argv):**
```text
az []
```

**What it does**

Executes `az` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 5: Subscription Enum

- Provider: `az`
- Operation ID (index): `4`
- Timeout: `60s`
- Output parser: `json`
- Stage: `1`

**Command template (argv):**
```text
az []
```

**What it does**

Executes `az` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 6: Resource Group List

- Provider: `az`
- Operation ID (index): `5`
- Timeout: `60s`
- Output parser: `json`
- Stage: `1`

**Command template (argv):**
```text
az []
```

**What it does**

Executes `az` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 7: Config List

- Provider: `gcloud`
- Operation ID (index): `6`
- Timeout: `60s`
- Output parser: `json`
- Stage: `1`

**Command template (argv):**
```text
gcloud []
```

**What it does**

Executes `gcloud` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 8: Project List

- Provider: `gcloud`
- Operation ID (index): `7`
- Timeout: `60s`
- Output parser: `json`
- Stage: `2`

**Command template (argv):**
```text
gcloud []
```

**What it does**

Executes `gcloud` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 9: Storage Buckets List

- Provider: `gcloud`
- Operation ID (index): `8`
- Timeout: `60s`
- Output parser: `json`
- Stage: `2`

**Command template (argv):**
```text
gcloud []
```

**What it does**

Executes `gcloud` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 10: Posture Scan

- Provider: `scout`
- Operation ID (index): `9`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
scout []
```

**What it does**

Executes `scout` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 11: Baseline Assessment

- Provider: `prowler`
- Operation ID (index): `10`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
prowler []
```

**What it does**

Executes `prowler` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 12: Iam Policy Scan

- Provider: `cloudsplaining`
- Operation ID (index): `11`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
cloudsplaining []
```

**What it does**

Executes `cloudsplaining` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 13: Report Create

- Provider: `cloudsplaining`
- Operation ID (index): `12`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
cloudsplaining []
```

**What it does**

Executes `cloudsplaining` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 14: Cluster Hunt

- Provider: `kube-hunter`
- Operation ID (index): `13`
- Timeout: `300s`
- Output parser: `json`
- Stage: `2`

**Command template (argv):**
```text
kube-hunter []
```

**What it does**

Executes `kube-hunter` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 15: Infrastructure Scan

- Provider: `checkov`
- Operation ID (index): `14`
- Timeout: `240s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
checkov []
```

**What it does**

Executes `checkov` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 16: Terraform Scan

- Provider: `terrascan`
- Operation ID (index): `15`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
terrascan []
```

**What it does**

Executes `terrascan` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 17: Misconfiguration Scan

- Provider: `trivy`
- Operation ID (index): `16`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
trivy []
```

**What it does**

Executes `trivy` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 18: Node Probe

- Provider: `kubeletctl`
- Operation ID (index): `17`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
kubeletctl []
```

**What it does**

Executes `kubeletctl` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 19: Cloud Secret Sweep

- Provider: `grep`
- Operation ID (index): `18`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
grep []
```

**What it does**

Searches files/output with `grep` for flag patterns, secrets, or high-signal strings.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 20: Cloud Quick Check Chain

- Provider: `python3`
- Operation ID (index): `19`
- Timeout: `180s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
python3 []
```

**What it does**

Runs a multi-step CTF triage workflow using `python3`. It executes ordered checks, continues on non-fatal step failures, and prints a consolidated per-step report for fast decision-making.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Review each step status (ok/fail/missing_tool/timeout), then focus on the first successful step that produced evidence. Use raw output for full details and processed output for summary/flags.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Take the most promising evidence from the chain and run a focused follow-up action (specific decoder/cracker/extractor/service probe) on that artifact or target.

## Capability: REVERSE ENGINEERING (`ctf.reverse-engineering`)

**Summary:** Challenge binaries: structure inspection, disassembly and embedded-string analysis

- Risk: `R1`
- Noise: `silent`
- Default timeout: `900s`
- Default parser: `lines`
- Actions: `25`

### When to use

Use this capability when the challenge matches **REVERSE ENGINEERING** workflows. Start with chain/quick actions when present, then run focused actions based on the evidence.

### Inputs (capability-level)

- `flag_format` (ctf_flag_format, optional)
- `challenge_file` (file, required)

### Actions (action-by-action)

#### Action 1: Type Identify

- Provider: `file`
- Operation ID (index): `0`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
file []
```

**What it does**

Performs static artifact analysis with `file` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 2: Protection Check

- Provider: `checksec`
- Operation ID (index): `1`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
checksec []
```

**What it does**

Performs static artifact analysis with `checksec` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 3: Full Header Dump

- Provider: `readelf`
- Operation ID (index): `2`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
readelf []
```

**What it does**

Performs static artifact analysis with `readelf` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 4: Symbol Table

- Provider: `readelf`
- Operation ID (index): `3`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
readelf []
```

**What it does**

Performs static artifact analysis with `readelf` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 5: Disassemble Text

- Provider: `objdump`
- Operation ID (index): `4`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
objdump []
```

**What it does**

Performs static artifact analysis with `objdump` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 6: Symbol Table

- Provider: `nm`
- Operation ID (index): `5`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
nm []
```

**What it does**

Executes `nm` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 7: String Sweep

- Provider: `strings`
- Operation ID (index): `6`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
strings []
```

**What it does**

Performs static artifact analysis with `strings` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 8: Unicode String Sweep

- Provider: `strings`
- Operation ID (index): `7`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
strings []
```

**What it does**

Performs static artifact analysis with `strings` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 9: Analysis Summary

- Provider: `radare2`
- Operation ID (index): `8`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
radare2 []
```

**What it does**

Executes `radare2` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 10: Function List

- Provider: `radare2`
- Operation ID (index): `9`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
radare2 []
```

**What it does**

Executes `radare2` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 11: Entry Analysis

- Provider: `rizin`
- Operation ID (index): `10`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
rizin []
```

**What it does**

Executes `rizin` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 12: Gadget Search

- Provider: `ROPgadget`
- Operation ID (index): `11`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
ROPgadget []
```

**What it does**

Performs static artifact analysis with `ROPgadget` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 13: Gadget Enum

- Provider: `ropper`
- Operation ID (index): `12`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
ropper []
```

**What it does**

Executes `ropper` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 14: Gadget Hunt

- Provider: `one_gadget`
- Operation ID (index): `13`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
one_gadget []
```

**What it does**

Executes `one_gadget` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 15: Batch Function List

- Provider: `gdb`
- Operation ID (index): `14`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
gdb []
```

**What it does**

Executes `gdb` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 16: Syscall Trace

- Provider: `strace`
- Operation ID (index): `15`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
strace []
```

**What it does**

Executes `strace` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 17: Library Call Trace

- Provider: `ltrace`
- Operation ID (index): `16`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
ltrace []
```

**What it does**

Executes `ltrace` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 18: Packer Check

- Provider: `upx`
- Operation ID (index): `17`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
upx []
```

**What it does**

Executes `upx` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 19: Unpack To Artifact

- Provider: `upx`
- Operation ID (index): `18`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
upx []
```

**What it does**

Executes `upx` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 20: Interpreter Print

- Provider: `patchelf`
- Operation ID (index): `19`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
patchelf []
```

**What it does**

Executes `patchelf` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 21: Hex Head

- Provider: `xxd`
- Operation ID (index): `20`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
xxd []
```

**What it does**

Executes `xxd` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 22: Checksum

- Provider: `md5sum`
- Operation ID (index): `21`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
md5sum []
```

**What it does**

Executes `md5sum` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 23: Metadata Sweep

- Provider: `exiftool`
- Operation ID (index): `22`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
exiftool []
```

**What it does**

Performs static artifact analysis with `exiftool` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 24: Interesting String Mine

- Provider: `grep`
- Operation ID (index): `23`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
grep []
```

**What it does**

Searches files/output with `grep` for flag patterns, secrets, or high-signal strings.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 25: Binary Triage Chain

- Provider: `python3`
- Operation ID (index): `24`
- Timeout: `240s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
python3 []
```

**What it does**

Runs a multi-step CTF triage workflow using `python3`. It executes ordered checks, continues on non-fatal step failures, and prints a consolidated per-step report for fast decision-making.

**Inputs/defaults**

- `challenge_file` (file, required) — Binary/challenge file to triage

**Expected output / how to interpret**

Review each step status (ok/fail/missing_tool/timeout), then focus on the first successful step that produced evidence. Use raw output for full details and processed output for summary/flags.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Take the most promising evidence from the chain and run a focused follow-up action (specific decoder/cracker/extractor/service probe) on that artifact or target.

## Capability: BINARY EXPLOITATION (`ctf.binary-exploitation`)

**Summary:** Challenge pwn targets: protection checks, gadget harvesting, offset discovery and exploit crafting

- Risk: `R4`
- Noise: `screaming`
- Default timeout: `900s`
- Default parser: `lines`
- Actions: `21`

### When to use

Use this capability when the challenge matches **BINARY EXPLOITATION** workflows. Start with chain/quick actions when present, then run focused actions based on the evidence.

### Inputs (capability-level)

- `flag_format` (ctf_flag_format, optional)
- `challenge_file` (file, required)
- `target` (target, optional)
- `port` (port, optional, default=`1337`)

### Actions (action-by-action)

#### Action 1: Protection Check

- Provider: `checksec`
- Operation ID (index): `0`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
checksec []
```

**What it does**

Performs static artifact analysis with `checksec` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 2: Type Identify

- Provider: `file`
- Operation ID (index): `1`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
file []
```

**What it does**

Performs static artifact analysis with `file` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 3: Program Headers

- Provider: `readelf`
- Operation ID (index): `2`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
readelf []
```

**What it does**

Performs static artifact analysis with `readelf` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 4: Dynamic Section

- Provider: `readelf`
- Operation ID (index): `3`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
readelf []
```

**What it does**

Performs static artifact analysis with `readelf` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 5: Disassemble Text

- Provider: `objdump`
- Operation ID (index): `4`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
objdump []
```

**What it does**

Performs static artifact analysis with `objdump` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 6: Rop Gadget Search

- Provider: `ROPgadget`
- Operation ID (index): `5`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
ROPgadget []
```

**What it does**

Performs static artifact analysis with `ROPgadget` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 7: Syscall Gadget Search

- Provider: `ROPgadget`
- Operation ID (index): `6`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
ROPgadget []
```

**What it does**

Performs static artifact analysis with `ROPgadget` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 8: Gadget Enum

- Provider: `ropper`
- Operation ID (index): `7`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
ropper []
```

**What it does**

Executes `ropper` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 9: Gadget Hunt

- Provider: `one_gadget`
- Operation ID (index): `8`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
one_gadget []
```

**What it does**

Executes `one_gadget` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 10: Function Inventory

- Provider: `gdb`
- Operation ID (index): `9`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
gdb []
```

**What it does**

Executes `gdb` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 11: Segfault Offset Probe

- Provider: `gdb`
- Operation ID (index): `10`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
gdb []
```

**What it does**

Executes `gdb` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 12: Syscall Trace

- Provider: `strace`
- Operation ID (index): `11`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
strace []
```

**What it does**

Executes `strace` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 13: Library Call Trace

- Provider: `ltrace`
- Operation ID (index): `12`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
ltrace []
```

**What it does**

Executes `ltrace` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 14: Symbol Table

- Provider: `nm`
- Operation ID (index): `13`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
nm []
```

**What it does**

Executes `nm` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 15: String Sweep

- Provider: `strings`
- Operation ID (index): `14`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
strings []
```

**What it does**

Performs static artifact analysis with `strings` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 16: Packer Check

- Provider: `upx`
- Operation ID (index): `15`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
upx []
```

**What it does**

Executes `upx` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 17: Cyclic Offset Find

- Provider: `python3`
- Operation ID (index): `16`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
python3 []
```

**What it does**

Runs a helper script to automate a CTF task and emit structured, operator-friendly output.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 18: Service Banner

- Provider: `ncat`
- Operation ID (index): `17`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
ncat []
```

**What it does**

Executes `ncat` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 19: Interpreter Print

- Provider: `patchelf`
- Operation ID (index): `18`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
patchelf []
```

**What it does**

Executes `patchelf` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 20: Local Service Mirror

- Provider: `socat`
- Operation ID (index): `19`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
socat []
```

**What it does**

Executes `socat` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 21: Binary Triage Chain

- Provider: `python3`
- Operation ID (index): `20`
- Timeout: `240s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
python3 []
```

**What it does**

Runs a multi-step CTF triage workflow using `python3`. It executes ordered checks, continues on non-fatal step failures, and prints a consolidated per-step report for fast decision-making.

**Inputs/defaults**

- `challenge_file` (file, required) — Binary/challenge file to triage

**Expected output / how to interpret**

Review each step status (ok/fail/missing_tool/timeout), then focus on the first successful step that produced evidence. Use raw output for full details and processed output for summary/flags.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Take the most promising evidence from the chain and run a focused follow-up action (specific decoder/cracker/extractor/service probe) on that artifact or target.

## Capability: NETWORK FORENSICS (`ctf.network-forensics`)

**Summary:** Challenge packet captures: protocol dissection, stream reassembly and credential recovery

- Risk: `R1`
- Noise: `silent`
- Default timeout: `900s`
- Default parser: `lines`
- Actions: `19`

### When to use

Use this capability when the challenge matches **NETWORK FORENSICS** workflows. Start with chain/quick actions when present, then run focused actions based on the evidence.

### Inputs (capability-level)

- `flag_format` (ctf_flag_format, optional)
- `pcap_file` (file, required)

### Actions (action-by-action)

#### Action 1: Capture Summary

- Provider: `capinfos`
- Operation ID (index): `0`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
capinfos []
```

**What it does**

Analyzes packet capture evidence with `capinfos` to surface protocols, conversations, and potential flag/data leakage.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 2: Conversation Summary

- Provider: `tshark`
- Operation ID (index): `1`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
tshark []
```

**What it does**

Analyzes packet capture evidence with `tshark` to surface protocols, conversations, and potential flag/data leakage.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 3: Protocol Hierarchy

- Provider: `tshark`
- Operation ID (index): `2`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
tshark []
```

**What it does**

Analyzes packet capture evidence with `tshark` to surface protocols, conversations, and potential flag/data leakage.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 4: Http Object Export

- Provider: `tshark`
- Operation ID (index): `3`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
tshark []
```

**What it does**

Analyzes packet capture evidence with `tshark` to surface protocols, conversations, and potential flag/data leakage.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 5: Credentials Extract

- Provider: `tshark`
- Operation ID (index): `4`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
tshark []
```

**What it does**

Analyzes packet capture evidence with `tshark` to surface protocols, conversations, and potential flag/data leakage.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 6: Dns Query Timeline

- Provider: `tshark`
- Operation ID (index): `5`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
tshark []
```

**What it does**

Analyzes packet capture evidence with `tshark` to surface protocols, conversations, and potential flag/data leakage.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 7: Ftp Data Extract

- Provider: `tshark`
- Operation ID (index): `6`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
tshark []
```

**What it does**

Analyzes packet capture evidence with `tshark` to surface protocols, conversations, and potential flag/data leakage.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 8: Time Window Slice

- Provider: `editcap`
- Operation ID (index): `7`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
editcap []
```

**What it does**

Executes `editcap` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 9: Merge Captures

- Provider: `mergecap`
- Operation ID (index): `8`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
mergecap []
```

**What it does**

Executes `mergecap` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 10: Stream Reconstruction

- Provider: `tcpflow`
- Operation ID (index): `9`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
tcpflow []
```

**What it does**

Executes `tcpflow` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 11: Pattern Search

- Provider: `ngrep`
- Operation ID (index): `10`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
ngrep []
```

**What it does**

Executes `ngrep` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 12: Packet Summary Read

- Provider: `tcpdump`
- Operation ID (index): `11`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
tcpdump []
```

**What it does**

Analyzes packet capture evidence with `tcpdump` to surface protocols, conversations, and potential flag/data leakage.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 13: Log Generation

- Provider: `zeek`
- Operation ID (index): `12`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
zeek []
```

**What it does**

Executes `zeek` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 14: Flow Records

- Provider: `argus`
- Operation ID (index): `13`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
argus []
```

**What it does**

Executes `argus` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 15: Key Derive Check

- Provider: `openssl`
- Operation ID (index): `14`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
openssl []
```

**What it does**

Executes `openssl` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 16: Embedded Payload Scan

- Provider: `binwalk`
- Operation ID (index): `15`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
binwalk []
```

**What it does**

Performs static artifact analysis with `binwalk` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 17: Carved Secret Sweep

- Provider: `grep`
- Operation ID (index): `16`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
grep []
```

**What it does**

Searches files/output with `grep` for flag patterns, secrets, or high-signal strings.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 18: Carved Object Listing

- Provider: `ls`
- Operation ID (index): `17`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
ls []
```

**What it does**

Executes `ls` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 19: PCAP Triage Chain

- Provider: `python3`
- Operation ID (index): `18`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
python3 []
```

**What it does**

Runs a multi-step CTF triage workflow using `python3`. It executes ordered checks, continues on non-fatal step failures, and prints a consolidated per-step report for fast decision-making.

**Inputs/defaults**

- `pcap_file` (file, required) — PCAP/PCAPNG file

**Expected output / how to interpret**

Review each step status (ok/fail/missing_tool/timeout), then focus on the first successful step that produced evidence. Use raw output for full details and processed output for summary/flags.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Take the most promising evidence from the chain and run a focused follow-up action (specific decoder/cracker/extractor/service probe) on that artifact or target.

## Capability: DIGITAL FORENSICS (`ctf.digital-forensics`)

**Summary:** Challenge disk and memory images: volume carving, file recovery, registry and artifact analysis

- Risk: `R1`
- Noise: `silent`
- Default timeout: `900s`
- Default parser: `lines`
- Actions: `30`

### When to use

Use this capability when the challenge matches **DIGITAL FORENSICS** workflows. Start with chain/quick actions when present, then run focused actions based on the evidence.

### Inputs (capability-level)

- `flag_format` (ctf_flag_format, optional)
- `evidence_file` (file, required)

### Actions (action-by-action)

#### Action 1: Image Identify

- Provider: `file`
- Operation ID (index): `0`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
file []
```

**What it does**

Performs static artifact analysis with `file` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 2: Partition Table

- Provider: `mmls`
- Operation ID (index): `1`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
mmls []
```

**What it does**

Executes `mmls` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 3: Filesystem Stats

- Provider: `fsstat`
- Operation ID (index): `2`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
fsstat []
```

**What it does**

Executes `fsstat` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 4: Filesystem Timeline

- Provider: `fls`
- Operation ID (index): `3`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
fls []
```

**What it does**

Executes `fls` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 5: Inode Recover

- Provider: `icat`
- Operation ID (index): `4`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
icat []
```

**What it does**

Executes `icat` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 6: Image Info

- Provider: `img_stat`
- Operation ID (index): `5`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
img_stat []
```

**What it does**

Executes `img_stat` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 7: Inode Detail

- Provider: `istat`
- Operation ID (index): `6`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
istat []
```

**What it does**

Executes `istat` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 8: Deleted File Recovery

- Provider: `tsk_recover`
- Operation ID (index): `7`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
tsk_recover []
```

**What it does**

Executes `tsk_recover` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 9: Signature Carve

- Provider: `foremost`
- Operation ID (index): `8`
- Timeout: `240s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
foremost []
```

**What it does**

Executes `foremost` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 10: Carve Sweep

- Provider: `scalpel`
- Operation ID (index): `9`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
scalpel []
```

**What it does**

Executes `scalpel` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 11: Carve Recover

- Provider: `photorec`
- Operation ID (index): `10`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
photorec []
```

**What it does**

Executes `photorec` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 12: Feature Extract

- Provider: `bulk_extractor`
- Operation ID (index): `11`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
bulk_extractor []
```

**What it does**

Executes `bulk_extractor` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 13: Registry Dump

- Provider: `reglookup`
- Operation ID (index): `12`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
reglookup []
```

**What it does**

Executes `reglookup` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 14: Memory Pslist

- Provider: `vol`
- Operation ID (index): `13`
- Timeout: `240s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
vol []
```

**What it does**

Executes `vol` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 15: Process List

- Provider: `vol`
- Operation ID (index): `14`
- Timeout: `240s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
vol []
```

**What it does**

Executes `vol` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 16: Signature Scan

- Provider: `binwalk`
- Operation ID (index): `15`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
binwalk []
```

**What it does**

Performs static artifact analysis with `binwalk` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 17: Carve Extraction

- Provider: `binwalk`
- Operation ID (index): `16`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
binwalk []
```

**What it does**

Performs static artifact analysis with `binwalk` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 18: Schema Dump

- Provider: `sqlite3`
- Operation ID (index): `17`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
sqlite3 []
```

**What it does**

Executes `sqlite3` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 19: Table Dump

- Provider: `sqlite3`
- Operation ID (index): `18`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
sqlite3 []
```

**What it does**

Executes `sqlite3` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 20: Metadata Sweep

- Provider: `exiftool`
- Operation ID (index): `19`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
exiftool []
```

**What it does**

Performs static artifact analysis with `exiftool` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 21: Exif Read

- Provider: `exiv2`
- Operation ID (index): `20`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
exiv2 []
```

**What it does**

Executes `exiv2` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 22: Pdf Info

- Provider: `pdfinfo`
- Operation ID (index): `21`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
pdfinfo []
```

**What it does**

Executes `pdfinfo` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 23: Macro Extract

- Provider: `olevba`
- Operation ID (index): `22`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
olevba []
```

**What it does**

Executes `olevba` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 24: Archive List

- Provider: `7z`
- Operation ID (index): `23`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
7z []
```

**What it does**

Executes `7z` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 25: Archive Extract

- Provider: `7z`
- Operation ID (index): `24`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
7z []
```

**What it does**

Executes `7z` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 26: String Sweep

- Provider: `strings`
- Operation ID (index): `25`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
strings []
```

**What it does**

Performs static artifact analysis with `strings` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 27: Evidence Checksum

- Provider: `md5sum`
- Operation ID (index): `26`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
md5sum []
```

**What it does**

Executes `md5sum` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 28: Carved Flag Sweep

- Provider: `grep`
- Operation ID (index): `27`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
grep []
```

**What it does**

Searches files/output with `grep` for flag patterns, secrets, or high-signal strings.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Any matching lines are flag candidates. Validate format/context before submission and save the matching run as evidence.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 29: Stego Triage Chain

- Provider: `python3`
- Operation ID (index): `28`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
python3 []
```

**What it does**

Runs a multi-step CTF triage workflow using `python3`. It executes ordered checks, continues on non-fatal step failures, and prints a consolidated per-step report for fast decision-making.

**Inputs/defaults**

- `media_file` (file, required) — Media file to triage

**Expected output / how to interpret**

Review each step status (ok/fail/missing_tool/timeout), then focus on the first successful step that produced evidence. Use raw output for full details and processed output for summary/flags.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Take the most promising evidence from the chain and run a focused follow-up action (specific decoder/cracker/extractor/service probe) on that artifact or target.

#### Action 30: Evidence File Triage Chain

- Provider: `python3`
- Operation ID (index): `29`
- Timeout: `240s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
python3 []
```

**What it does**

Runs a multi-step CTF triage workflow using `python3`. It executes ordered checks, continues on non-fatal step failures, and prints a consolidated per-step report for fast decision-making.

**Inputs/defaults**

- `evidence_file` (file, required) — Evidence file to triage

**Expected output / how to interpret**

Review each step status (ok/fail/missing_tool/timeout), then focus on the first successful step that produced evidence. Use raw output for full details and processed output for summary/flags.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Take the most promising evidence from the chain and run a focused follow-up action (specific decoder/cracker/extractor/service probe) on that artifact or target.

## Capability: CRYPTO CHALLENGES (`ctf.cryptography`)

**Summary:** Challenge crypto material: encoding layers, hash cracking, cipher analysis and token decoding

- Risk: `R1`
- Noise: `silent`
- Default timeout: `900s`
- Default parser: `lines`
- Actions: `19`

### When to use

Use this capability when the challenge matches **CRYPTO CHALLENGES** workflows. Start with chain/quick actions when present, then run focused actions based on the evidence.

### Inputs (capability-level)

- `flag_format` (ctf_flag_format, optional)
- `token` (ctf_token, optional)
- `challenge_file` (file, optional)
- `n_value` (text, optional)

### Actions (action-by-action)

#### Action 1: Encode Decode

- Provider: `openssl`
- Operation ID (index): `0`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
openssl []
```

**What it does**

Executes `openssl` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 2: X509 Inspect

- Provider: `openssl`
- Operation ID (index): `1`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
openssl []
```

**What it does**

Executes `openssl` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 3: Rsa Private Dump

- Provider: `openssl`
- Operation ID (index): `2`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
openssl []
```

**What it does**

Executes `openssl` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 4: Rsa Factor Check

- Provider: `openssl`
- Operation ID (index): `3`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
openssl []
```

**What it does**

Executes `openssl` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 5: Decode Pass

- Provider: `base64`
- Operation ID (index): `4`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
base64 []
```

**What it does**

Executes `base64` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 6: Decode Attempt

- Provider: `base32`
- Operation ID (index): `5`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
base32 []
```

**What it does**

Executes `base32` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 7: Hex Dump

- Provider: `xxd`
- Operation ID (index): `6`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
xxd []
```

**What it does**

Executes `xxd` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 8: Integer Factor

- Provider: `factor`
- Operation ID (index): `7`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
factor []
```

**What it does**

Executes `factor` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 9: Hash Identify

- Provider: `hashid`
- Operation ID (index): `8`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
hashid []
```

**What it does**

Executes `hashid` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 10: Hash Classify

- Provider: `hash-identifier`
- Operation ID (index): `9`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
hash-identifier []
```

**What it does**

Executes `hash-identifier` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 11: Dictionary Crack

- Provider: `john`
- Operation ID (index): `10`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
john []
```

**What it does**

Attempts offline cracking/recovery with `john` using available inputs/wordlists.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 12: Dictionary Attack

- Provider: `hashcat`
- Operation ID (index): `11`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
hashcat []
```

**What it does**

Attempts offline cracking/recovery with `hashcat` using available inputs/wordlists.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 13: Key Hash Extract

- Provider: `ssh2john`
- Operation ID (index): `12`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
ssh2john []
```

**What it does**

Executes `ssh2john` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 14: Archive Hash Extract

- Provider: `zip2john`
- Operation ID (index): `13`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
zip2john []
```

**What it does**

Executes `zip2john` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 15: Zip Brute

- Provider: `fcrackzip`
- Operation ID (index): `14`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
fcrackzip []
```

**What it does**

Attempts offline cracking/recovery with `fcrackzip` using available inputs/wordlists.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 16: Encrypted Archive List

- Provider: `7z`
- Operation ID (index): `15`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
7z []
```

**What it does**

Executes `7z` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 17: String Sweep

- Provider: `strings`
- Operation ID (index): `16`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
strings []
```

**What it does**

Performs static artifact analysis with `strings` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 18: Key Material Sweep

- Provider: `grep`
- Operation ID (index): `17`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
grep []
```

**What it does**

Searches files/output with `grep` for flag patterns, secrets, or high-signal strings.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 19: Crypto Quick Triage Chain

- Provider: `python3`
- Operation ID (index): `18`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
python3 []
```

**What it does**

Runs a multi-step CTF triage workflow using `python3`. It executes ordered checks, continues on non-fatal step failures, and prints a consolidated per-step report for fast decision-making.

**Inputs/defaults**

- `challenge_file` (file, required) — Challenge/token file to triage

**Expected output / how to interpret**

Review each step status (ok/fail/missing_tool/timeout), then focus on the first successful step that produced evidence. Use raw output for full details and processed output for summary/flags.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Take the most promising evidence from the chain and run a focused follow-up action (specific decoder/cracker/extractor/service probe) on that artifact or target.

## Capability: STEGO ANALYSIS (`ctf.steganography`)

**Summary:** Challenge media files: steganography extraction, metadata sweep and embedded payload carving

- Risk: `R1`
- Noise: `silent`
- Default timeout: `900s`
- Default parser: `lines`
- Actions: `18`

### When to use

Use this capability when the challenge matches **STEGO ANALYSIS** workflows. Start with chain/quick actions when present, then run focused actions based on the evidence.

### Inputs (capability-level)

- `flag_format` (ctf_flag_format, optional)
- `media_file` (file, required)
- `password` (secret, optional)

### Actions (action-by-action)

#### Action 1: Type Identify

- Provider: `file`
- Operation ID (index): `0`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
file []
```

**What it does**

Performs static artifact analysis with `file` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 2: Metadata Sweep

- Provider: `exiftool`
- Operation ID (index): `1`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
exiftool []
```

**What it does**

Performs static artifact analysis with `exiftool` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 3: Exif Read

- Provider: `exiv2`
- Operation ID (index): `2`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
exiv2 []
```

**What it does**

Executes `exiv2` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 4: Png Structure Check

- Provider: `pngcheck`
- Operation ID (index): `3`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
pngcheck []
```

**What it does**

Executes `pngcheck` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 5: Image Identify

- Provider: `identify`
- Operation ID (index): `4`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
identify []
```

**What it does**

Executes `identify` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 6: Signature Scan

- Provider: `binwalk`
- Operation ID (index): `5`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
binwalk []
```

**What it does**

Performs static artifact analysis with `binwalk` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 7: Carve Extraction

- Provider: `binwalk`
- Operation ID (index): `6`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
binwalk []
```

**What it does**

Performs static artifact analysis with `binwalk` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 8: Embedded Data Check

- Provider: `steghide`
- Operation ID (index): `7`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
steghide []
```

**What it does**

Executes `steghide` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 9: Passphrase Extract

- Provider: `steghide`
- Operation ID (index): `8`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
steghide []
```

**What it does**

Executes `steghide` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 10: Lsb Channel Scan

- Provider: `zsteg`
- Operation ID (index): `9`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
zsteg []
```

**What it does**

Executes `zsteg` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 11: Stego Extract

- Provider: `outguess`
- Operation ID (index): `10`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
outguess []
```

**What it does**

Executes `outguess` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 12: Passphrase Crack

- Provider: `stegseek`
- Operation ID (index): `11`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
stegseek []
```

**What it does**

Executes `stegseek` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 13: Embedded File Carve

- Provider: `foremost`
- Operation ID (index): `12`
- Timeout: `240s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
foremost []
```

**What it does**

Executes `foremost` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 14: Audio Stats

- Provider: `sox`
- Operation ID (index): `13`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
sox []
```

**What it does**

Executes `sox` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 15: Spectrogram Render

- Provider: `sox`
- Operation ID (index): `14`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
sox []
```

**What it does**

Executes `sox` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 16: String Sweep

- Provider: `strings`
- Operation ID (index): `15`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
strings []
```

**What it does**

Performs static artifact analysis with `strings` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 17: Hex Head

- Provider: `xxd`
- Operation ID (index): `16`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
xxd []
```

**What it does**

Executes `xxd` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 18: Carved Evidence Listing

- Provider: `ls`
- Operation ID (index): `17`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
ls []
```

**What it does**

Executes `ls` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

## Capability: PRIVILEGE ESCALATION (`ctf.privilege-escalation`)

**Summary:** Challenge host footholds: suid hunting, capability audit, cron and permission misconfiguration analysis

- Risk: `R1`
- Noise: `silent`
- Default timeout: `900s`
- Default parser: `lines`
- Actions: `19`

### When to use

Use this capability when the challenge matches **PRIVILEGE ESCALATION** workflows. Start with chain/quick actions when present, then run focused actions based on the evidence.

### Inputs (capability-level)

- `flag_format` (ctf_flag_format, optional)
- `priv_dir` (path, optional)
- `priv_target` (file, optional)
- `priv_file` (file, optional)

### Actions (action-by-action)

#### Action 1: Suid Sweep

- Provider: `find`
- Operation ID (index): `0`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
find []
```

**What it does**

Executes `find` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 2: Sgid Sweep

- Provider: `find`
- Operation ID (index): `1`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
find []
```

**What it does**

Executes `find` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 3: World Writable Hunt

- Provider: `find`
- Operation ID (index): `2`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
find []
```

**What it does**

Executes `find` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 4: Capability Audit

- Provider: `getcap`
- Operation ID (index): `3`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
getcap []
```

**What it does**

Executes `getcap` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 5: Acl Sweep

- Provider: `getfacl`
- Operation ID (index): `4`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
getfacl []
```

**What it does**

Executes `getfacl` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 6: Current Identity

- Provider: `id`
- Operation ID (index): `5`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
id []
```

**What it does**

Executes `id` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 7: Environment Dump

- Provider: `env`
- Operation ID (index): `6`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
env []
```

**What it does**

Executes `env` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 8: Process Snapshot

- Provider: `ps`
- Operation ID (index): `7`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
ps []
```

**What it does**

Executes `ps` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 9: Listening Sockets

- Provider: `ss`
- Operation ID (index): `8`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
ss []
```

**What it does**

Executes `ss` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 10: Cron Enum

- Provider: `crontab`
- Operation ID (index): `9`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
crontab []
```

**What it does**

Executes `crontab` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 11: Sudo List

- Provider: `sudo`
- Operation ID (index): `10`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
sudo []
```

**What it does**

Executes `sudo` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 12: Suid Syscall Trace

- Provider: `strace`
- Operation ID (index): `11`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
strace []
```

**What it does**

Executes `strace` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 13: Suid Binary Disasm

- Provider: `objdump`
- Operation ID (index): `12`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
objdump []
```

**What it does**

Performs static artifact analysis with `objdump` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 14: Suid String Sweep

- Provider: `strings`
- Operation ID (index): `13`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
strings []
```

**What it does**

Performs static artifact analysis with `strings` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 15: Library Trace

- Provider: `ltrace`
- Operation ID (index): `14`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
ltrace []
```

**What it does**

Executes `ltrace` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 16: History Db Dump

- Provider: `sqlite3`
- Operation ID (index): `15`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
sqlite3 []
```

**What it does**

Executes `sqlite3` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 17: Key Inspect

- Provider: `openssl`
- Operation ID (index): `16`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
openssl []
```

**What it does**

Executes `openssl` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 18: Acl Audit

- Provider: `getfacl`
- Operation ID (index): `17`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
getfacl []
```

**What it does**

Executes `getfacl` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 19: Privesc Quick Sweep Chain

- Provider: `python3`
- Operation ID (index): `18`
- Timeout: `180s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
python3 []
```

**What it does**

Runs a multi-step CTF triage workflow using `python3`. It executes ordered checks, continues on non-fatal step failures, and prints a consolidated per-step report for fast decision-making.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Review each step status (ok/fail/missing_tool/timeout), then focus on the first successful step that produced evidence. Use raw output for full details and processed output for summary/flags.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Take the most promising evidence from the chain and run a focused follow-up action (specific decoder/cracker/extractor/service probe) on that artifact or target.

## Capability: WIRELESS IOT (`ctf.wireless-iot`)

**Summary:** Challenge wireless targets: capture analysis, handshake cracking and bluetooth enumeration

- Risk: `R1`
- Noise: `silent`
- Default timeout: `900s`
- Default parser: `lines`
- Actions: `20`

### When to use

Use this capability when the challenge matches **WIRELESS IOT** workflows. Start with chain/quick actions when present, then run focused actions based on the evidence.

### Inputs (capability-level)

- `flag_format` (ctf_flag_format, optional)
- `capture_file` (file, optional)
- `interface` (interface, optional, default=`wlan0`)
- `target` (target, optional)

### Actions (action-by-action)

#### Action 1: Capture Analysis

- Provider: `aircrack-ng`
- Operation ID (index): `0`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
aircrack-ng []
```

**What it does**

Executes `aircrack-ng` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 2: Handshake Crack

- Provider: `aircrack-ng`
- Operation ID (index): `1`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
aircrack-ng []
```

**What it does**

Executes `aircrack-ng` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 3: Capture Decrypt

- Provider: `airdecap-ng`
- Operation ID (index): `2`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
airdecap-ng []
```

**What it does**

Executes `airdecap-ng` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 4: Monitor Sweep

- Provider: `airodump-ng`
- Operation ID (index): `3`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
airodump-ng []
```

**What it does**

Executes `airodump-ng` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 5: Rogue Ap

- Provider: `airbase-ng`
- Operation ID (index): `4`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
airbase-ng []
```

**What it does**

Executes `airbase-ng` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 6: Capture Start

- Provider: `hcxdumptool`
- Operation ID (index): `5`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
hcxdumptool []
```

**What it does**

Executes `hcxdumptool` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 7: Hash Extraction

- Provider: `hcxpcapngtool`
- Operation ID (index): `6`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
hcxpcapngtool []
```

**What it does**

Executes `hcxpcapngtool` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 8: Wps Scan

- Provider: `wash`
- Operation ID (index): `7`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
wash []
```

**What it does**

Executes `wash` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 9: Wps Pixie Dust

- Provider: `reaver`
- Operation ID (index): `8`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
reaver []
```

**What it does**

Executes `reaver` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 10: Wps Brute

- Provider: `bully`
- Operation ID (index): `9`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
bully []
```

**What it does**

Executes `bully` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 11: Deauth Probe

- Provider: `mdk4`
- Operation ID (index): `10`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
mdk4 []
```

**What it does**

Executes `mdk4` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 12: Module Probe

- Provider: `bettercap`
- Operation ID (index): `11`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
bettercap []
```

**What it does**

Executes `bettercap` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 13: Device List

- Provider: `bluetoothctl`
- Operation ID (index): `12`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
bluetoothctl []
```

**What it does**

Executes `bluetoothctl` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 14: Interface Info

- Provider: `wavemon`
- Operation ID (index): `13`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
wavemon []
```

**What it does**

Executes `wavemon` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 15: Capture Dissect

- Provider: `tshark`
- Operation ID (index): `14`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
tshark []
```

**What it does**

Analyzes packet capture evidence with `tshark` to surface protocols, conversations, and potential flag/data leakage.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 16: Beacon Survey

- Provider: `tshark`
- Operation ID (index): `15`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
tshark []
```

**What it does**

Analyzes packet capture evidence with `tshark` to surface protocols, conversations, and potential flag/data leakage.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 17: Handshake Export

- Provider: `tshark`
- Operation ID (index): `16`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
tshark []
```

**What it does**

Analyzes packet capture evidence with `tshark` to surface protocols, conversations, and potential flag/data leakage.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 18: Packet Summary

- Provider: `tcpdump`
- Operation ID (index): `17`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
tcpdump []
```

**What it does**

Analyzes packet capture evidence with `tcpdump` to surface protocols, conversations, and potential flag/data leakage.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 19: Capture Summary

- Provider: `capinfos`
- Operation ID (index): `18`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
capinfos []
```

**What it does**

Analyzes packet capture evidence with `capinfos` to surface protocols, conversations, and potential flag/data leakage.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 20: Wireless Quick Check Chain

- Provider: `python3`
- Operation ID (index): `19`
- Timeout: `180s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
python3 []
```

**What it does**

Runs a multi-step CTF triage workflow using `python3`. It executes ordered checks, continues on non-fatal step failures, and prints a consolidated per-step report for fast decision-making.

**Inputs/defaults**

- `capture_file` (file, optional) — Optional capture file
- `interface` (interface, optional, default=`wlan0`) — Wireless interface

**Expected output / how to interpret**

Review each step status (ok/fail/missing_tool/timeout), then focus on the first successful step that produced evidence. Use raw output for full details and processed output for summary/flags.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Take the most promising evidence from the chain and run a focused follow-up action (specific decoder/cracker/extractor/service probe) on that artifact or target.

## Capability: SCRIPTING MISC (`ctf.scripting-misc`)

**Summary:** Challenge odds and ends: encoding ladders, archive layers, sql archaeology and file identification

- Risk: `R1`
- Noise: `silent`
- Default timeout: `900s`
- Default parser: `lines`
- Actions: `27`

### When to use

Use this capability when the challenge matches **SCRIPTING MISC** workflows. Start with chain/quick actions when present, then run focused actions based on the evidence.

### Inputs (capability-level)

- `flag_format` (ctf_flag_format, optional)
- `challenge_file` (file, optional)
- `token` (ctf_token, optional)
- `target` (target, optional)

### Actions (action-by-action)

#### Action 1: Type Identify

- Provider: `file`
- Operation ID (index): `0`
- Timeout: `20s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
file []
```

**What it does**

Performs static artifact analysis with `file` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 2: Decode Pass

- Provider: `base64`
- Operation ID (index): `1`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
base64 []
```

**What it does**

Executes `base64` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 3: Decode Attempt

- Provider: `base32`
- Operation ID (index): `2`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
base32 []
```

**What it does**

Executes `base32` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 4: Hex Dump

- Provider: `xxd`
- Operation ID (index): `3`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
xxd []
```

**What it does**

Executes `xxd` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 5: Decompress Check

- Provider: `gzip`
- Operation ID (index): `4`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
gzip []
```

**What it does**

Executes `gzip` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 6: Archive List

- Provider: `7z`
- Operation ID (index): `5`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
7z []
```

**What it does**

Executes `7z` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 7: Archive Extract

- Provider: `7z`
- Operation ID (index): `6`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
7z []
```

**What it does**

Executes `7z` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 8: Zip List

- Provider: `unzip`
- Operation ID (index): `7`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
unzip []
```

**What it does**

Executes `unzip` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 9: Zip Extract

- Provider: `unzip`
- Operation ID (index): `8`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
unzip []
```

**What it does**

Executes `unzip` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 10: Schema Dump

- Provider: `sqlite3`
- Operation ID (index): `9`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
sqlite3 []
```

**What it does**

Executes `sqlite3` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 11: Table Dump

- Provider: `sqlite3`
- Operation ID (index): `10`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
sqlite3 []
```

**What it does**

Executes `sqlite3` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 12: String Sweep

- Provider: `strings`
- Operation ID (index): `11`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
strings []
```

**What it does**

Performs static artifact analysis with `strings` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 13: Metadata Sweep

- Provider: `exiftool`
- Operation ID (index): `12`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
exiftool []
```

**What it does**

Performs static artifact analysis with `exiftool` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 14: Extracted Metadata Sweep

- Provider: `exiftool`
- Operation ID (index): `13`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
exiftool []
```

**What it does**

Performs static artifact analysis with `exiftool` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 15: Signature Scan

- Provider: `binwalk`
- Operation ID (index): `14`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
binwalk []
```

**What it does**

Performs static artifact analysis with `binwalk` to extract structure, metadata, or exploitable clues from the target file.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 16: Script Execute

- Provider: `python3`
- Operation ID (index): `15`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `3`

**Command template (argv):**
```text
python3 []
```

**What it does**

Runs a helper script to automate a CTF task and emit structured, operator-friendly output.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 17: Cert Inspect

- Provider: `openssl`
- Operation ID (index): `16`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
openssl []
```

**What it does**

Executes `openssl` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 18: Der To Pem

- Provider: `openssl`
- Operation ID (index): `17`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
openssl []
```

**What it does**

Executes `openssl` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 19: Json Probe

- Provider: `jq`
- Operation ID (index): `18`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
jq []
```

**What it does**

Executes `jq` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 20: Checksum

- Provider: `md5sum`
- Operation ID (index): `19`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
md5sum []
```

**What it does**

Executes `md5sum` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 21: Strong Checksum

- Provider: `sha256sum`
- Operation ID (index): `20`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
sha256sum []
```

**What it does**

Executes `sha256sum` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 22: Integer Factor

- Provider: `factor`
- Operation ID (index): `21`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
factor []
```

**What it does**

Executes `factor` for this CTF action and captures output for analysis.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 23: Endpoint Fetch

- Provider: `curl`
- Operation ID (index): `22`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
curl []
```

**What it does**

Uses `curl` to probe the web target, inspect behavior/headers/technology, and collect actionable HTTP evidence.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 24: Resource Mirror

- Provider: `wget`
- Operation ID (index): `23`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
wget []
```

**What it does**

Uses `wget` to probe the web target, inspect behavior/headers/technology, and collect actionable HTTP evidence.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 25: Capture Dissect

- Provider: `tshark`
- Operation ID (index): `24`
- Timeout: `60s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
tshark []
```

**What it does**

Analyzes packet capture evidence with `tshark` to surface protocols, conversations, and potential flag/data leakage.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Check processed output for extracted assets/findings/flags, then inspect raw output for context. If output is empty, verify input, permissions, and provider installation.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 26: Extracted Flag Sweep

- Provider: `grep`
- Operation ID (index): `25`
- Timeout: `30s`
- Output parser: `lines`
- Stage: `2`

**Command template (argv):**
```text
grep []
```

**What it does**

Searches files/output with `grep` for flag patterns, secrets, or high-signal strings.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Any matching lines are flag candidates. Validate format/context before submission and save the matching run as evidence.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Use the discovered evidence to choose the next focused CTF action in this same capability or a related CTF capability (web/rev/pwn/crypto/forensics/stego).

#### Action 27: File Triage Chain

- Provider: `python3`
- Operation ID (index): `26`
- Timeout: `180s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
python3 []
```

**What it does**

Runs a multi-step CTF triage workflow using `python3`. It executes ordered checks, continues on non-fatal step failures, and prints a consolidated per-step report for fast decision-making.

**Inputs/defaults**

- `challenge_file` (file, required) — File to triage

**Expected output / how to interpret**

Review each step status (ok/fail/missing_tool/timeout), then focus on the first successful step that produced evidence. Use raw output for full details and processed output for summary/flags.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Take the most promising evidence from the chain and run a focused follow-up action (specific decoder/cracker/extractor/service probe) on that artifact or target.

## Capability: FLAG SCANNING (`ctf.flag-scanning`)

**Summary:** Hunt the flag across finished runs: sweep recorded raw evidence for the flag value, its bare prefix, and any flag-shaped string

- Risk: `R1`
- Noise: `silent`
- Default timeout: `900s`
- Default parser: `lines`
- Actions: `5`

### When to use

Use this capability when the challenge matches **FLAG SCANNING** workflows. Start with chain/quick actions when present, then run focused actions based on the evidence.

### Inputs (capability-level)

- `flag_format` (ctf_flag_format, required)
- `scan_dir` (path, required)
- `braced_pattern` (text, optional)
- `shape_pattern` (text, optional)

### Actions (action-by-action)

#### Action 1: Braced Value Sweep

- Provider: `grep`
- Operation ID (index): `0`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
grep []
```

**What it does**

Searches files/output with `grep` for flag patterns, secrets, or high-signal strings.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Any matching lines are flag candidates. Validate format/context before submission and save the matching run as evidence.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

If a candidate is found, validate it against the challenge format and preserve the run. If not found, run triage/extraction on new artifacts and rescan.

#### Action 2: Bare Prefix Sweep

- Provider: `grep`
- Operation ID (index): `1`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
grep []
```

**What it does**

Searches files/output with `grep` for flag patterns, secrets, or high-signal strings.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Any matching lines are flag candidates. Validate format/context before submission and save the matching run as evidence.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

If a candidate is found, validate it against the challenge format and preserve the run. If not found, run triage/extraction on new artifacts and rescan.

#### Action 3: Flag Shape Sweep

- Provider: `grep`
- Operation ID (index): `2`
- Timeout: `180s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
grep []
```

**What it does**

Searches files/output with `grep` for flag patterns, secrets, or high-signal strings.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Any matching lines are flag candidates. Validate format/context before submission and save the matching run as evidence.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

If a candidate is found, validate it against the challenge format and preserve the run. If not found, run triage/extraction on new artifacts and rescan.

#### Action 4: Ripgrep Braced Sweep

- Provider: `rg`
- Operation ID (index): `3`
- Timeout: `120s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
rg []
```

**What it does**

Searches files/output with `rg` for flag patterns, secrets, or high-signal strings.

**Inputs/defaults**

- Uses capability-level inputs (no action-specific input override).

**Expected output / how to interpret**

Any matching lines are flag candidates. Validate format/context before submission and save the matching run as evidence.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

If a candidate is found, validate it against the challenge format and preserve the run. If not found, run triage/extraction on new artifacts and rescan.

#### Action 5: Flag Hunt Chain

- Provider: `python3`
- Operation ID (index): `4`
- Timeout: `300s`
- Output parser: `lines`
- Stage: `1`

**Command template (argv):**
```text
python3 []
```

**What it does**

Runs a multi-step CTF triage workflow using `python3`. It executes ordered checks, continues on non-fatal step failures, and prints a consolidated per-step report for fast decision-making.

**Inputs/defaults**

- `scan_dir` (path, required) — Directory or file to scan
- `flag_format` (ctf_flag_format, optional)

**Expected output / how to interpret**

Review each step status (ok/fail/missing_tool/timeout), then focus on the first successful step that produced evidence. Use raw output for full details and processed output for summary/flags.

**Failure modes / troubleshooting**

Common failures: missing provider/tool, invalid input/path, permission denied, target unreachable, or timeout on large input. Check the failure reason, stderr in run detail, and rerun with narrower scope or corrected input.

**Next recommended step**

Take the most promising evidence from the chain and run a focused follow-up action (specific decoder/cracker/extractor/service probe) on that artifact or target.
