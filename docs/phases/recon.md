# Recon Phase (v1.5.0)

## Overview
Recon is a staged, artifact-gated pipeline. Each capability declares inputs, artifact dependencies, and named outputs. Operations run as `argv` or `script` (bash -euo pipefail) with raw evidence, proof classification, and post-processed outputs.

## Global I/O Rules
- One primary input per capability; optional overrides have defaults.
- Every recon operation declares `out_file` (schema-3 enforced).
- Runner writes raw stdout/stderr + manifest + plan + proof; script mode stores `op.sh`.
- Empty output is written as typed `empty_reason` in the out_file.
- Planner enforces `requires_artifacts` with named missing-artifact errors.
- Post processors: `lowercase`, `strip_scheme`, `dedupe`, `drop_wildcard`, `drop_out_of_scope`, `keep_status`, `tag_provenance`, `unfurl`, `sort_unique`, `truncate_lines` (and safe passthroughs for `jq/merge_json/score`).
- Proof status: `proven|checked|empty|failed` (from `success_regex`/failure/signal).

## Workflow / Stages
1. `recon.scope-intake` -> `scope.txt`, `wildcard_ips.txt`, `resolvers.txt`
2. Discovery: subdomains/certs/dns/asn/archive/osint/username/email/whois/cloud
3. Validation: `live-host-probe` -> `live.json`/`live.txt`; ports/services/infra/banner/ip/iot
4. Surface mapping: tech/waf/content/urls/params/js/api/vhost/screenshot/takeover/git/code/metadata/darkweb
5. Graph/report: `attack-surface-graph` -> `assets.json`,`graph.json`,`recon-report.md`; `recon.report` renders report.

## Capability Index
| Capability | Label | Risk | Noise | Ops | Requires | Provides |
|---|---|---:|---:|---:|---|---|
| `recon.scope-intake` | SCOPE INTAKE | R0 | silent | 3 |  | 'artifact:scope.txt','artifact:wildcard_ips.txt','artifact:resolvers.txt' |
| `recon.subdomain-discovery` | SUBDOMAIN DISCOVERY | R1 | low | 3 | 'artifact:scope.txt' | 'artifact:subs_raw.txt','artifact:subs.txt','asset:domain' |
| `recon.dns-mapping` | DNS MAPPING | R0 | silent | 3 | 'artifact:scope.txt' | 'artifact:dns.json','artifact:dns.txt' |
| `recon.email-harvesting` | EMAIL HARVESTING | R1 | low | 1 | 'artifact:scope.txt' | 'artifact:emails.txt' |
| `recon.whois-intelligence` | WHOIS INTELLIGENCE | R1 | low | 1 | 'artifact:scope.txt' | 'artifact:whois.txt','artifact:rdap.json' |
| `recon.certificate-intel` | CERTIFICATE INTEL | R1 | low | 1 | 'artifact:scope.txt' | 'artifact:certs.json','artifact:san.txt' |
| `recon.asn-mapping` | ASN MAPPING | R1 | low | 1 | 'artifact:scope.txt' | 'artifact:asn.json' |
| `recon.cloud-exposure` | CLOUD EXPOSURE | R1 | low | 1 | 'artifact:scope.txt' | 'artifact:buckets.json' |
| `recon.username-discovery` | USERNAME DISCOVERY | R0 | low | 1 | 'artifact:scope.txt' | 'artifact:usernames.json' |
| `recon.tech-fingerprint` | TECH FINGERPRINT | R1 | low | 1 | 'artifact:live.txt' | 'artifact:tech.json' |
| `recon.web-crawling` | WEB CRAWLING | R1 | medium | 1 | 'artifact:live.txt' | 'artifact:urls.txt' |
| `recon.archive-mining` | ARCHIVE MINING | R0 | low | 1 | 'artifact:scope.txt' | 'artifact:archive_urls.txt' |
| `recon.metadata-extraction` | METADATA EXTRACTION | R1 | low | 1 |  | 'artifact:metadata.txt' |
| `recon.network-mapping` | NETWORK MAPPING | R0 | low | 1 | 'artifact:scope.txt' | 'artifact:network.txt' |
| `recon.osint-gathering` | OSINT GATHERING | R0 | low | 1 | 'artifact:scope.txt' | 'artifact:osint.txt' |
| `recon.infra-profiling` | INFRA PROFILING | R1 | low | 1 | 'artifact:scope.txt' | 'artifact:infra.json' |
| `recon.code-leakage` | CODE LEAKAGE | R0 | low | 1 |  | 'artifact:code_leaks.txt' |
| `recon.ip-intelligence` | IP INTELLIGENCE | R0 | low | 1 |  | 'artifact:ip_intel.json' |
| `recon.banner-grabbing` | BANNER GRABBING | R1 | low | 1 |  | 'artifact:banner.txt' |
| `recon.js-recon` | JS RECON | R0 | low | 2 | 'artifact:live.txt' | 'artifact:js_urls.txt','artifact:js_endpoints.txt' |
| `recon.takeover-hunting` | TAKEOVER HUNTING | R0 | silent | 1 | 'artifact:subs.txt' | 'artifact:takeover.json' |
| `recon.iot-exposure` | IOT EXPOSURE | R1 | low | 1 |  | 'artifact:iot.json' |
| `recon.darkweb-monitoring` | DARKWEB MONITORING | R0 | low | 1 | 'artifact:scope.txt' | 'artifact:darkweb.json' |
| `recon.attack-surface-graph` | ATTACK SURFACE GRAPH | R0 | silent | 1 |  | 'artifact:assets.json','artifact:graph.json','artifact:recon-report.md' |
| `recon.report` | RECON REPORT | R0 | silent | 1 | 'artifact:assets.json' | 'artifact:recon-report.md' |
| `recon.live-host-probe` | LIVE HOST PROBE | R1 | low | 2 | 'artifact:scope.txt' | 'artifact:live.json','artifact:live.txt' |
| `recon.waf-cdn-detect` | WAF CDN DETECT | R1 | low | 2 | 'artifact:live.txt' | 'artifact:waf.json','artifact:origins.txt' |
| `recon.content-discovery` | CONTENT DISCOVERY | R2 | medium | 1 | 'artifact:live.txt' | 'artifact:content.json' |
| `recon.parameter-discovery` | PARAMETER DISCOVERY | R1 | medium | 1 | 'artifact:live.txt' | 'artifact:params.json' |
| `recon.api-discovery` | API DISCOVERY | R1 | low | 1 | 'artifact:live.txt' | 'artifact:api.json' |
| `recon.vhost-discovery` | VHOST DISCOVERY | R1 | medium | 1 | 'artifact:live.txt' | 'artifact:vhosts.json' |
| `recon.screenshot-capture` | SCREENSHOT CAPTURE | R0 | low | 1 | 'artifact:live.txt' | 'artifact:screenshots' |

## recon.scope-intake

**Label:** SCOPE INTAKE  
**Summary:** Normalize target scope, establish wildcard baseline, and publish resolver pool  
**Risk/Noise:** R0 / silent  
**Requires artifacts:** (none)  
**Provides:** 'artifact:scope.txt','artifact:wildcard_ips.txt','artifact:resolvers.txt'

### Inputs
- `target` (text, required=true)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | Normalize Scope | script | `bash` | `{artifacts}/scope.txt` | short |  | `.+` | 'lowercase','sort_unique' |
| 2 | Wildcard Baseline | script | `bash` | `{artifacts}/wildcard_ips.txt` | short |  | `` | 'sort_unique' |
| 3 | Resolver Pool | script | `bash` | `{artifacts}/resolvers.txt` | short |  | `` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.subdomain-discovery

**Label:** SUBDOMAIN DISCOVERY  
**Summary:** Staged passive, active, and confirmed subdomain enumeration with provenance and scope filtering  
**Risk/Noise:** R1 / low  
**Requires artifacts:** 'artifact:scope.txt'  
**Provides:** 'artifact:subs_raw.txt','artifact:subs.txt','asset:domain'

### Inputs
- `domain` (domain, required=true)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | Passive Sources | script | `bash` | `{artifacts}/subs_raw.txt` | normal | passive | `.+` | 'lowercase','sort_unique','drop_out_of_scope','tag_provenance' |
| 2 | Active Brute | script | `bash` | `{artifacts}/recon_subdomain-discovery/brute_clean.txt` | long | active | `.+` | 'lowercase','sort_unique','drop_out_of_scope','tag_provenance' |
| 3 | Confirm and Merge | script | `bash` | `{artifacts}/subs.txt` | normal | confirm | `.+` | 'lowercase','sort_unique','drop_out_of_scope' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.dns-mapping

**Label:** DNS MAPPING  
**Summary:** Collect DNS records, zone-transfer attempt, and structured DNS JSON for in-scope domain  
**Risk/Noise:** R0 / silent  
**Requires artifacts:** 'artifact:scope.txt'  
**Provides:** 'artifact:dns.json','artifact:dns.txt'

### Inputs
- `domain` (domain, required=true)
- `nameserver` (text, required=false, default=1.1.1.1)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | DNS Records | script | `bash` | `{artifacts}/dns.txt` | short | passive | `.+` | 'sort_unique' |
| 2 | AXFR Attempt | script | `bash` | `{artifacts}/recon_dns-mapping/axfr.txt` | short | active | `.+` | 'sort_unique' |
| 3 | Structured DNS JSON | script | `bash` | `{artifacts}/dns.json` | normal | confirm | `domain|dns|A|MX|NS` |  |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.email-harvesting

**Label:** EMAIL HARVESTING  
**Summary:** Harvest emails/usernames from public sources with provenance and dedupe.  
**Risk/Noise:** R1 / low  
**Requires artifacts:** 'artifact:scope.txt'  
**Provides:** 'artifact:emails.txt'

### Inputs
- `domain` (domain, required=true)
- `limit` (text, required=false, default=200)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | Harvest Emails | script | `bash` | `{artifacts}/emails.txt` | long | passive | `.+` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.whois-intelligence

**Label:** WHOIS INTELLIGENCE  
**Summary:** Collect WHOIS/RDAP ownership and registration evidence.  
**Risk/Noise:** R1 / low  
**Requires artifacts:** 'artifact:scope.txt'  
**Provides:** 'artifact:whois.txt','artifact:rdap.json'

### Inputs
- `domain` (domain, required=true)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | WHOIS Lookup | script | `bash` | `{artifacts}/whois.txt` | short | passive | `.+` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.certificate-intel

**Label:** CERTIFICATE INTEL  
**Summary:** Collect certificate SANs and TLS metadata for the target.  
**Risk/Noise:** R1 / low  
**Requires artifacts:** 'artifact:scope.txt'  
**Provides:** 'artifact:certs.json','artifact:san.txt'

### Inputs
- `domain` (domain, required=true)
- `port` (port, required=false, default=443)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | Certificate Intel | script | `bash` | `{artifacts}/certs.json` | normal | passive | `domain` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.asn-mapping

**Label:** ASN MAPPING  
**Summary:** Map domain/IP/org to ASN and prefix evidence.  
**Risk/Noise:** R1 / low  
**Requires artifacts:** 'artifact:scope.txt'  
**Provides:** 'artifact:asn.json'

### Inputs
- `domain` (domain, required=true)
- `org` (text, required=false)
- `cidr` (cidr, required=false)
- `ip` (ip, required=false)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | ASN Map | script | `bash` | `{artifacts}/asn.json` | normal | passive | `domain` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.cloud-exposure

**Label:** CLOUD EXPOSURE  
**Summary:** Enumerate cloud storage/bucket exposure candidates for a domain/keyword.  
**Risk/Noise:** R1 / low  
**Requires artifacts:** 'artifact:scope.txt'  
**Provides:** 'artifact:buckets.json'

### Inputs
- `domain` (domain, required=true)
- `keyword` (text, required=false)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | Cloud Exposure Enum | script | `bash` | `{artifacts}/buckets.json` | long | active | `keyword` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.username-discovery

**Label:** USERNAME DISCOVERY  
**Summary:** Discover username presence across public sources for a target handle.  
**Risk/Noise:** R0 / low  
**Requires artifacts:** 'artifact:scope.txt'  
**Provides:** 'artifact:usernames.json'

### Inputs
- `username` (text, required=true)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | Username Discovery | script | `bash` | `{artifacts}/usernames.json` | long | passive | `username` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.tech-fingerprint

**Label:** TECH FINGERPRINT  
**Summary:** Fingerprint web technologies, headers, and TLS hints for a URL.  
**Risk/Noise:** R1 / low  
**Requires artifacts:** 'artifact:live.txt'  
**Provides:** 'artifact:tech.json'

### Inputs
- `url` (url, required=true)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | Tech Fingerprint | script | `bash` | `{artifacts}/tech.json` | normal | passive | `url` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.web-crawling

**Label:** WEB CRAWLING  
**Summary:** Crawl live target to harvest URLs and endpoints.  
**Risk/Noise:** R1 / medium  
**Requires artifacts:** 'artifact:live.txt'  
**Provides:** 'artifact:urls.txt'

### Inputs
- `url` (url, required=true)
- `depth` (text, required=false, default=2)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | Crawl URLs | script | `bash` | `{artifacts}/urls.txt` | long | active | `.+` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.archive-mining

**Label:** ARCHIVE MINING  
**Summary:** Mine historical URLs from archives for target domain.  
**Risk/Noise:** R0 / low  
**Requires artifacts:** 'artifact:scope.txt'  
**Provides:** 'artifact:archive_urls.txt'

### Inputs
- `domain` (domain, required=true)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | Archive URLs | script | `bash` | `{artifacts}/archive_urls.txt` | long | passive | `.+` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.metadata-extraction

**Label:** METADATA EXTRACTION  
**Summary:** Extract document/media metadata from a local path or downloaded artifact.  
**Risk/Noise:** R1 / low  
**Requires artifacts:** (none)  
**Provides:** 'artifact:metadata.txt'

### Inputs
- `path` (text, required=true)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | Extract Metadata | script | `bash` | `{artifacts}/metadata.txt` | normal | local | `.+` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.network-mapping

**Label:** NETWORK MAPPING  
**Summary:** Discover live hosts and basic network map from CIDR/target.  
**Risk/Noise:** R0 / low  
**Requires artifacts:** 'artifact:scope.txt'  
**Provides:** 'artifact:network.txt'

### Inputs
- `target` (text, required=true)
- `cidr` (cidr, required=false)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | Network Discovery | script | `bash` | `{artifacts}/network.txt` | normal | active | `.+` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.osint-gathering

**Label:** OSINT GATHERING  
**Summary:** Collect passive OSINT mentions and source pivots for a domain.  
**Risk/Noise:** R0 / low  
**Requires artifacts:** 'artifact:scope.txt'  
**Provides:** 'artifact:osint.txt'

### Inputs
- `domain` (domain, required=true)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | OSINT Collect | script | `bash` | `{artifacts}/osint.txt` | long | passive | `.+` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.infra-profiling

**Label:** INFRA PROFILING  
**Summary:** Profile infrastructure headers/TLS/services for a target host.  
**Risk/Noise:** R1 / low  
**Requires artifacts:** 'artifact:scope.txt'  
**Provides:** 'artifact:infra.json'

### Inputs
- `target` (text, required=true)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | Infra Profile | script | `bash` | `{artifacts}/infra.json` | normal | passive | `target` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.code-leakage

**Label:** CODE LEAKAGE  
**Summary:** Scan local path for leaked secrets and git exposure.  
**Risk/Noise:** R0 / low  
**Requires artifacts:** (none)  
**Provides:** 'artifact:code_leaks.txt'

### Inputs
- `path` (text, required=true)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | Code Leak Scan | script | `bash` | `{artifacts}/code_leaks.txt` | normal | local | `.+` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.ip-intelligence

**Label:** IP INTELLIGENCE  
**Summary:** Collect WHOIS/geo/ASN intelligence for an IP/CIDR.  
**Risk/Noise:** R0 / low  
**Requires artifacts:** (none)  
**Provides:** 'artifact:ip_intel.json'

### Inputs
- `ip` (ip, required=true)
- `cidr` (cidr, required=false)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | IP Intel | script | `bash` | `{artifacts}/ip_intel.json` | short | passive | `ip` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.banner-grabbing

**Label:** BANNER GRABBING  
**Summary:** Grab service banners from a target port.  
**Risk/Noise:** R1 / low  
**Requires artifacts:** (none)  
**Provides:** 'artifact:banner.txt'

### Inputs
- `target` (text, required=true)
- `port` (port, required=true)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | Grab Banner | script | `bash` | `{artifacts}/banner.txt` | short | active | `.+` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.js-recon

**Label:** JS RECON  
**Summary:** Collect JS URLs, fetch scripts, and extract endpoints/secrets candidates  
**Risk/Noise:** R0 / low  
**Requires artifacts:** 'artifact:live.txt'  
**Provides:** 'artifact:js_urls.txt','artifact:js_endpoints.txt'

### Inputs
- `url` (url, required=true)
- `domain` (domain, required=false)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | JS URL Harvest | script | `bash` | `{artifacts}/js_urls.txt` | normal | passive | `.+` | 'sort_unique' |
| 2 | JS Endpoint Extract | script | `bash` | `{artifacts}/js_endpoints.txt` | long | active | `.+` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.takeover-hunting

**Label:** TAKEOVER HUNTING  
**Summary:** Detect dangling CNAMEs and probable subdomain takeover candidates with evidence  
**Risk/Noise:** R0 / silent  
**Requires artifacts:** 'artifact:subs.txt'  
**Provides:** 'artifact:takeover.json'

### Inputs
- `domain` (domain, required=true)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | CNAME and Takeover Check | script | `bash` | `{artifacts}/takeover.json` | normal | confirm | `candidates|template|host` |  |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.iot-exposure

**Label:** IOT EXPOSURE  
**Summary:** Check IoT/MQTT/service exposure indicators on target.  
**Risk/Noise:** R1 / low  
**Requires artifacts:** (none)  
**Provides:** 'artifact:iot.json'

### Inputs
- `target` (text, required=true)
- `broker` (text, required=false)
- `interface` (text, required=false)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | IoT Exposure Check | script | `bash` | `{artifacts}/iot.json` | normal | active | `target` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.darkweb-monitoring

**Label:** DARKWEB MONITORING  
**Summary:** Check breach/paste-source indicators for domain/email (authorized monitoring).  
**Risk/Noise:** R0 / low  
**Requires artifacts:** 'artifact:scope.txt'  
**Provides:** 'artifact:darkweb.json'

### Inputs
- `domain` (domain, required=true)
- `email` (email, required=false)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | Exposure Monitor | script | `bash` | `{artifacts}/darkweb.json` | normal | passive | `domain` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.attack-surface-graph

**Label:** ATTACK SURFACE GRAPH  
**Summary:** Merge recon artifacts into assets.json, graph.json, and ranked report  
**Risk/Noise:** R0 / silent  
**Requires artifacts:** (none)  
**Provides:** 'artifact:assets.json','artifact:graph.json','artifact:recon-report.md'

### Inputs
- (none)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | Build Graph | script | `bash` | `{artifacts}/assets.json` | short |  | `hosts` |  |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.report

**Label:** RECON REPORT  
**Summary:** Render recon markdown report from merged assets  
**Risk/Noise:** R0 / silent  
**Requires artifacts:** 'artifact:assets.json'  
**Provides:** 'artifact:recon-report.md'

### Inputs
- (none)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | Render Report | script | `bash` | `{artifacts}/recon-report.md` | short |  | `recon-report.md` |  |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.live-host-probe

**Label:** LIVE HOST PROBE  
**Summary:** Probe candidate hosts for live HTTP services and emit live.json contract  
**Risk/Noise:** R1 / low  
**Requires artifacts:** 'artifact:scope.txt'  
**Provides:** 'artifact:live.json','artifact:live.txt'

### Inputs
- `domain` (domain, required=true)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | Probe Live Hosts | argv | `httpx-pd` | `{artifacts}/recon_live-host-probe/httpx.json` | normal |  | `.+` | 'sort_unique' |
| 2 | Build Live Contract | script | `httpx-pd` | `{artifacts}/live.txt` | short |  | `[0-9]+` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.waf-cdn-detect

**Label:** WAF CDN DETECT  
**Summary:** Detect WAF/CDN fronting and identify origin candidates  
**Risk/Noise:** R1 / low  
**Requires artifacts:** 'artifact:live.txt'  
**Provides:** 'artifact:waf.json','artifact:origins.txt'

### Inputs
- `url` (url, required=true)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | WAF Detect | argv | `wafw00f` | `{artifacts}/recon_waf-cdn-detect/waf.json` | normal |  | `.+` | 'sort_unique' |
| 2 | Origin Candidates | script | `wafw00f` | `{artifacts}/origins.txt` | short |  | `.+` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.content-discovery

**Label:** CONTENT DISCOVERY  
**Summary:** Discover directories/files on live web targets with calibrated output  
**Risk/Noise:** R2 / medium  
**Requires artifacts:** 'artifact:live.txt'  
**Provides:** 'artifact:content.json'

### Inputs
- `url` (url, required=true)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | Directory Discovery | argv | `ffuf` | `{artifacts}/recon_content-discovery/ffuf.json` | long |  | `.+` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.parameter-discovery

**Label:** PARAMETER DISCOVERY  
**Summary:** Discover hidden and reflected parameters from harvested URLs  
**Risk/Noise:** R1 / medium  
**Requires artifacts:** 'artifact:live.txt'  
**Provides:** 'artifact:params.json'

### Inputs
- `url` (url, required=true)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | Parameter Discovery | argv | `arjun` | `{artifacts}/recon_parameter-discovery/arjun.json` | long |  | `.+` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.api-discovery

**Label:** API DISCOVERY  
**Summary:** Discover API endpoints, specs, and GraphQL surfaces  
**Risk/Noise:** R1 / low  
**Requires artifacts:** 'artifact:live.txt'  
**Provides:** 'artifact:api.json'

### Inputs
- `url` (url, required=true)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | API Path Discovery | argv | `ffuf` | `{artifacts}/recon_api-discovery/ffuf.json` | normal |  | `.+` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.vhost-discovery

**Label:** VHOST DISCOVERY  
**Summary:** Discover virtual hosts by Host-header fuzzing  
**Risk/Noise:** R1 / medium  
**Requires artifacts:** 'artifact:live.txt'  
**Provides:** 'artifact:vhosts.json'

### Inputs
- `url` (url, required=true)
- `domain` (domain, required=true)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | VHost Fuzz | argv | `ffuf` | `{artifacts}/recon_vhost-discovery/vhosts.json` | long |  | `.+` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## recon.screenshot-capture

**Label:** SCREENSHOT CAPTURE  
**Summary:** Capture screenshots of live hosts for visual triage  
**Risk/Noise:** R0 / low  
**Requires artifacts:** 'artifact:live.txt'  
**Provides:** 'artifact:screenshots'

### Inputs
- `url` (url, required=false)

### Actions
| # | Action | Runner | Binary | Out file | Timeout | Depth | Success | Post |
|---:|---|---|---|---|---|---|---|---|
| 1 | Screenshot Live Hosts | argv | `gowitness` | `{artifacts}/recon_screenshot-capture/gowitness.txt` | long |  | `.+` | 'sort_unique' |

**Expected evidence:** raw stdout/stderr, manifest.json, plan.json, proof.txt, and the declared out_file per action. Script actions also store op.sh.

**Failure/timeout cases:** non-zero exit classifies as failed/provider-error/timeout per runner; missing required inputs/artifacts fail planning with named error; empty output is written as typed empty_reason.

**Next action:** use produced artifacts as inputs/gates for downstream capabilities (see Workflow).

## Troubleshooting
- **Missing artifact:** planner fails with `missing required artifact: ...`; run the upstream capability first.
- **Provider missing:** runner returns provider-missing; install the binary or use an available provider.
- **Empty output:** out_file contains `empty_reason:` and proof may be `empty`/`checked` depending on gate.
- **Timeout:** increase timeout class/operation timeout or narrow scope.

## Smoke / Checks
- `cargo test -p e84n-core --lib`
- `cargo check -p e84n-api`
- `python3 scripts/check-recon-catalog.py`
- `python3 scripts/check-recon-duplicates.py`
- `python3 scripts/validate-json-schema.py schemas/assets.schema.json /tmp/84n-assets.json`
- `./scripts/smoke-recon.sh`

## Known Limits
- Some legacy recon capabilities were deep-rewritten as script pipelines; others retain schema-3 contracts and should be further tuned per target environment/tool availability.
- Full external lab validation (wildcard DNS, soft-404, CDN front, dangling CNAME) requires a dedicated test lab; smoke script provides deterministic local/structural validation.
- `jq/merge_json/score` post processors are safe passthrough placeholders; complex transforms are handled in script-mode actions.

---

# Recon v4.0.0 Advancement Blueprint (V4-S01, 2027-01-02)

This section is the current authoritative blueprint for the upgraded recon
script. The v1.5.0 section above is retained as historical evidence.

## Script contract status

- File: `scripts/phases/recon/recon.py`
- Manifest schema: `4` (`engine_min_version: 2.0.0`)
- Preserved legacy surface: 35 capabilities, 351 legacy operations (IDs and
  action names unchanged), plus 21 new advanced chained actions = 372 total.
- Parsers registered in manifest: 26 `recon_*_json` parser IDs.
- Every operation has a non-empty `chain`, `parser`, `output_contract`,
  `evidence_kind`, `timeout_class`, risk/phase metadata, and `input_bindings`
  where a compatible downstream output exists.
- Runtime emits `84n.phase.result.v1` to `E84N_RESULT_PATH`/`--json-result` or
  `result.json`, plus `outputs.json` (`84n.outputs.v1`) for DB ingestion.
- Chain steps execute in order, write per-step `chain/<nn>_<name>/stdout.txt`
  and `stderr.txt`, and expose `{prev}` as the previous step artifact path.
- Bound outputs resolve from `E84N_INPUT_BINDINGS` / `--input-bindings` /
  `--input-output` into `{bound_<key>_file}` tokens and are recorded in
  `input_outputs` with output id/source action/timestamp.
- Wordlist resolution checks `E84N_WORDLISTS_DIR` first, then known paths, then
  a generated fallback; the source path is recorded in the envelope.

## Advanced actions added (in addition to all legacy actions)

| Capability | New advanced action(s) | Chain intent |
|---|---|---|
| `recon.scope-intake` | Wildcard Noise Floor, Seed Lattice Expand | Random-label wildcard DNS floor + apex variant expansion/resolution |
| `recon.subdomain-discovery` | CT Grammar Synthesis, Takeover Graph Recombine | CT SAN grammar mining + CNAME dangling graph recombination |
| `recon.dns-mapping` | DNS Graph Enrich | Full record dump -> host extraction -> resolution graph |
| `recon.live-host-probe` | Live Probe Chain | Bound hosts -> httpx/curl live probe -> normalized live URLs |
| `recon.port-discovery` | Port Service Pipeline | Bound hosts -> naabu/nmap ports -> service fingerprint |
| `recon.service-fingerprint` | CPE Fingerprint Ladder | Bound ports -> nmap version -> CPE/product extraction |
| `recon.url-harvesting` | Archive Delta URL Ladder | Seed -> CDX/wayback/gau -> merged historical URLs |
| `recon.js-analysis` | JS Source Ladder, JS Secret Decode Ladder | Script fetch -> sourcemap/host extraction -> secret fetch/base64 decode |
| `recon.parameter-discovery` | Parameter Grammar Mining | URL/JS/HTML sources -> parameter grammar -> candidate list |
| `recon.api-discovery` | API Schema Synthesizer | Swagger/OpenAPI/GraphQL path discovery -> route extraction |
| `recon.content-discovery` | Soft404 Noise Calibrated Discovery | Random-path baseline -> calibrated path probe -> filtered results |
| `recon.vhost` | VHOST Differential Matrix | Baseline hash -> Host/X-Forwarded-Host matrix -> hidden vhost diff |
| `recon.origin-discovery` | Origin Flight Correlation | DNS/MX/SPF/TLS SAN correlation -> origin candidates |
| `recon.cloud-storage` | Cloud Bucket Grammar | Domain grammar variants -> S3/GCS response probing |
| `recon.screenshot` | Screenshot Perceptual Cluster | Bound URLs -> screenshots -> deduped cluster metadata |
| `recon.takeover` | Takeover Confidence Chain | Bound hosts -> CNAME -> dangling/resolves classification |
| `recon.code-leakage` | Secret Ladder Scan | Bound URLs -> fetch -> secret pattern extraction |
| `recon.attack-surface-graph` | Graph Confidence Merge | Artifact merge -> host/IP counts and normalized graph summary |

## Output-as-input bindings (dropdown metadata)

Declared bindings include:
- subdomain/DNS/live/origin/takeover consume `scope`, `subdomains`, `dns`,
  `certificates`, `waf_cdn`, `live_urls` outputs.
- URL/JS/parameter/API/content/vhost/code-leakage consume `live_urls`, `urls`,
  `js_assets`, `content`, `vhosts` outputs.
- port/service consume `subdomains`/`live_urls`/`ports` outputs.
- graph/report consume structured recon output kinds.

The UI/API must filter the input dropdown to these accepted kinds/capabilities,
show `ACTION NAME - timestamp`, and inject the selected output through
`E84N_INPUT_BINDINGS` (or `--input-bindings`) so the script records provenance.

## Evidence / tests run (2027-01-02)

- `python3 -m py_compile scripts/phases/recon/recon.py` PASS.
- `python3 scripts/phases/recon/recon.py --manifest` PASS: schema 4, 35 caps,
  372 ops, 26 parsers, every op has chain, 199 ops have bindings.
- `python3 scripts/phases/recon/recon.py --selftest` PASS:
  `{"ok": true, "schema": 4, "capabilities": 35, "operations": 372, "parsers": 26}`.
- Offline live test: `recon.scope-intake Normalize Scope` produced valid
  `result.json`, `outputs.json`, 3 chain steps, parsed scope asset.
- Binding fixture test: `recon.live-host-probe Live Probe Chain` consumed a
  bound output path and recorded `input_outputs` provenance.
- Advanced chain test: `recon.attack-surface-graph Graph Confidence Merge`
  executed 4 linked chain steps and emitted output kind `graph`.
- Advanced network test: `recon.scope-intake Wildcard Noise Floor` executed 4
  linked steps and emitted output kind `scope`.

## Remaining for V4-S01

- Engine catalog compatibility gate (`cargo test`) could not run locally because
  `cargo` is absent in this workspace; manifest shape retains legacy schema
  fields for engine compatibility.
- Operator review/approval required before starting `V4-S02 surface`.

---

# Recon v4.1.0 Deep Advancement (V41-S01, 2027-01-02)

This is the authoritative deep-redo blueprint for recon. v4.0.0 section above is retained as first-pass history.

## What changed in v4.1.0
- Capabilities: **35 -> 45** (+10 new deep capabilities; all legacy IDs preserved).
- Operations: **372 -> 472** (+100 new chained actions); total parsers: **36**; chain metadata on all 472 operations; input bindings on 299 operations.
- All actions now execute as ordered chains. Runtime enforces previous-step output handoff: downstream steps consume `{prev}` (legacy commands without explicit `{prev}` are piped from previous step output automatically), and every new action uses explicit `{prev}`/artifact pipelines across 3-4 commands.
- Enriched output kinds/parsers for all new capabilities, and assets extraction (URLs, hosts, IPs, emails, CVEs, secrets, proofs, findings) in result envelope + `outputs.json` for UI/database ingestion.

## New capabilities (45 total)
| Capability | Why it exists / offensive value |
|---|---|
| `recon.naming-grammar` | Synthesize subdomain naming grammar from CT/DNS and predict unseen environments/services/hosts, resolve only high-confidence predictions |
| `recon.passive-dns-history` | Build historical DNS/IP/URL timeline (CDX, CT, Wayback, URLScan, reverse IP), find old hosts and resolution changes |
| `recon.routing-intel` | ASN/BGP prefix, peer/upstream, RPKI, route and CIDR ownership mapping for infrastructure expansion |
| `recon.tls-cluster` | JARM/JA3S/cert SAN/favicon/HSTS/ALPN/SNI differential clustering for origin/vhost association |
| `recon.js-api-contract` | Extract JS script graph, sourcemaps, endpoint/param/auth/secret contracts, GraphQL/OpenAPI schema deltas and API version matrix |
| `recon.credential-leak-hunt` | Hunt leaked credentials/secrets in GitHub/Gist/NPM/PyPI/git history/buckets/env configs/JS/email patterns and validate/dedupe |
| `recon.cloud-tenant-map` | Map Microsoft/Google/Okta/Auth0/AWS/Azure/CDN tenants, MX/SPF, bucket grammar and exposed cloud metadata |
| `recon.supply-chain-exposure` | Map third-party script domains, analytics/SaaS CNAMEs, SPF includes, package registries, CI/CD endpoints, dependency leaks and SRI |
| `recon.web3-surface` | ENS/IPFS/RPC/wallet/contract/dapp bundle/NFT/chain RPC surface extraction |
| `recon.attack-path-scoring` | Correlate recon outputs into entity graph, high-value service/panel/takeover/leak/cloud/tech hypotheses and ranked attack paths for report handoff |

## New chained actions (10 per new capability = 100)
Every new capability ships 10 multi-step actions:
- naming-grammar: Grammar Extract, Prefix Frequency, Environment Predict, Region Predict, Numbered Service Ladder, Separator Variants, Depth Ladder, Resolve Predicted, Novelty Score, Grammar Consolidate.
- passive-dns-history: CDX Domain Timeline, CT Timeline Diff, Wayback Host Timeline, URLScan History, DNS History Lookup, Reverse IP History, Old Host Resolve, Historical URL Delta, Host First Seen Rank, Passive DNS Consolidate.
- routing-intel: ASN Resolve, Prefix Enumerate, Peer Upstream Map, RPKI ROA Check, BGP Route Query, CIDR Ownership Graph, IP Neighbor Reverse, Geo Org Enrich, Route Delta, Routing Consolidate.
- tls-cluster: JARM Fingerprint, JA3S Cert Fingerprint, SAN Cluster Extract, Cert Issuer Chain, Favicon Hash Cluster, HSTS Header Pivot, ALPN HTTP2 Probe, SNI Vhost Correlation, Origin Candidate Cluster, TLS Cluster Consolidate.
- js-api-contract: Script Graph Extract, SourceMap Fetch, Endpoint Regex Ladder, Parameter Object Map, Auth Scheme Extract, Token Secret Extract, GraphQL Schema Probe, OpenAPI Swagger Delta, API Version Matrix, API Contract Consolidate.
- credential-leak-hunt: GitHub Code Query, Gist Paste Query, NPM PyPI Leak Scan, Git History Leak, Bucket Leak Probe, Env Config Leak Sweep, JS Secret Ladder, Email Password Pattern, Leak Validation Dedupe, Leak Consolidate.
- cloud-tenant-map: Tenant Domain Resolve, Workspace MX Pivot, Okta Auth0 Probe, AWS Region Bucket CNAME, Azure Blob Tenant CNAME, CloudFront Cloudflare Map, CDN Provider Guess, Bucket Name Grammar, Exposed Metadata Probe, Cloud Tenant Consolidate.
- supply-chain-exposure: Script Tag Domain Harvest, Analytics Ad Tech Pivot, SPF Include Pivot, SaaS CNAME Pivot, Package Registry Search, CI CD Endpoint Discovery, Dependency Leak Scan, Subresource Integrity Check, Third Party Graph, Supply Chain Consolidate.
- web3-surface: ENS DNS Pivot, IPFS Gateway Ladder, Smart Contract Endpoint Extract, RPC Endpoint Enumeration, Wallet API Key Leak, Dapp JS Bundle Scan, NFT Metadata Pivot, Chain RPC Probe, Contract API Surface, Web3 Consolidate.
- attack-path-scoring: Output Inventory, Asset Entity Graph, High Value Service Score, Exposed Panel Score, Takeover Score, Leak to Login Path, Cloud Exposure Score, Technology Vuln Hypothesis, Ranked Attack Paths, Report Handoff.

## Chain/output contract
- Each action runs all commands in one action invocation and writes one final normalized output file plus raw/step evidence under `chain/<nn>_<name>/`.
- Output of step N is passed as `{prev}` artifact to step N+1 (new actions explicitly; legacy actions automatically piped when missing token).
- Every action emits `84n.phase.result.v1` + `outputs.json`; new output kinds include `naming_grammar`, `passive_dns`, `routing_intel`, `tls_cluster`, `js_api_contract`, `credential_leaks`, `cloud_tenant`, `supply_chain`, `web3_surface`, `attack_paths`.
- Input bindings allow UI filtered output selection from recon/surface outputs.

## Evidence / tests (2027-01-02)
- `python3 -m py_compile scripts/phases/recon/recon.py` PASS.
- `--manifest` PASS: schema 4, **45 capabilities**, **472 operations**, 36 parsers, 472 chains, 299 bindings.
- `--selftest` PASS: `{"ok": true, "schema": 4, "capabilities": 45, "operations": 472, "parsers": 36}`.
- Fixture runs: routing-intel ASN Resolve, js-api-contract Script Graph Extract, attack-path-scoring Report Handoff, legacy Normalize Scope all emitted valid result/output envelopes; new capability output kinds and parser IDs verified.
- Engine cargo/UI gates remain environment-blocked locally.
