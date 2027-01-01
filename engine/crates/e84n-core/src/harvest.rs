use crate::model::{ParseOutcome, ParsedAsset, ParsedFinding};

#[derive(Debug, Clone, Default)]
pub struct HarvestSummary {
    pub assets: usize,
    pub findings: usize,
    pub unparsed: u32,
    pub meaningful: bool,
}

pub fn is_banner_line(line: &str) -> bool {
    let l = line.trim().to_lowercase();
    if l.is_empty() {
        return true;
    }
    let banner_markers = [
        "nuclei",
        "projectdiscovery",
        "httpx",
        "naabu",
        "subfinder",
        "dnsx",
        "katana",
        "________",
        "\\____",
        "/_/",
        "v2.",
        "v3.",
        "current version",
        "templates loaded",
        "[inf]",
        "[wrn]",
        "[dbg]",
        "loading",
        "powered by",
        "community templates",
        "developer team",
        "start time:",
        "nmap scan report for",
        "nmap done:",
        "scanned in",
        "_http-title:",
        "did not follow redirect",
    ];
    if l.starts_with("____")
        || l.starts_with("\\____")
        || l.starts_with("/___")
        || l.starts_with("/_/")
    {
        return true;
    }
    if l.starts_with('[') && (l.contains("[inf]") || l.contains("[wrn]") || l.contains("[dbg]")) {
        return true;
    }
    // garbled/control chars
    let weird = line
        .chars()
        .filter(|c| c.is_control() && *c != '\n' && *c != '\t')
        .count();
    if weird > 0 {
        return true;
    }
    let printable = line
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .count();
    if !line.is_empty() && printable * 100 / line.chars().count().max(1) < 70 {
        return true;
    }
    banner_markers.iter().any(|m| l.contains(m))
        && (l.len() < 160
            || l.starts_with('[')
            || l.contains("templates")
            || l.contains("developer"))
}

pub fn is_noise_line(line: &str) -> bool {
    let t = line.trim();
    if t.is_empty() {
        return true;
    }
    if is_banner_line(t) {
        return true;
    }
    let l = t.to_lowercase();
    // shell/provider chatter and command markers
    if l.starts_with("### provider")
        || l.starts_with("### cmd")
        || l.starts_with("### end provider")
    {
        return true;
    }
    if l.starts_with("[")
        && (l.contains("] running")
            || l.ends_with("] ok")
            || l.contains("] failed")
            || l.contains("] skip"))
    {
        return true;
    }
    if l.starts_with("usage:") || l.starts_with("error:") || l.starts_with("warning:") {
        return true;
    }
    if t.chars().all(|c| !c.is_alphanumeric()) {
        return true;
    }
    false
}

pub fn meaningful_lines(raw: &str) -> Vec<String> {
    raw.lines()
        .map(|l| l.trim_end().to_string())
        .filter(|l| {
            let t = l.trim();
            if t.is_empty() {
                return false;
            }
            if is_noise_line(t) {
                return false;
            }
            // keep actual useful lines
            if looks_like_url(t) || looks_like_ip(t) || looks_like_domain(t) {
                return true;
            }
            if t.starts_with('{') || t.starts_with('[') {
                return true;
            }
            if t.contains("/tcp") || t.contains("/udp") {
                return true;
            }
            if t.to_lowercase().contains("open") && t.contains('/') {
                return true;
            }
            if t.starts_with('|') {
                return false;
            } // raw script detail is parsed; avoid noisy leftovers
              // drop very short or mostly punctuation leftovers
            let letters = t.chars().filter(|c| c.is_alphanumeric()).count();
            letters >= 4
        })
        .collect()
}

pub fn has_meaningful_output(stdout: &str, parsed: &ParseOutcome) -> bool {
    if !parsed.findings.is_empty() || !parsed.assets.is_empty() {
        return true;
    }
    if !extract_flag_tokens(stdout).is_empty() {
        return true;
    }
    !meaningful_lines(stdout).is_empty()
}

pub fn summarize(parsed: &ParseOutcome, stdout: &str) -> HarvestSummary {
    HarvestSummary {
        assets: parsed.assets.len(),
        findings: parsed.findings.len(),
        unparsed: parsed.unparsed_count,
        meaningful: has_meaningful_output(stdout, parsed),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_processed_text(
    capability_id: &str,
    operation_name: &str,
    provider: &str,
    command_preview: &str,
    status: &str,
    exit_code: i32,
    duration_ms: u64,
    failure_reason: &str,
    stdout: &str,
    stderr: &str,
    parsed: &ParseOutcome,
) -> String {
    build_processed_text_with_format(
        capability_id,
        operation_name,
        provider,
        command_preview,
        status,
        exit_code,
        duration_ms,
        failure_reason,
        stdout,
        stderr,
        parsed,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_processed_text_with_format(
    capability_id: &str,
    operation_name: &str,
    _provider: &str,
    _command_preview: &str,
    status: &str,
    exit_code: i32,
    duration_ms: u64,
    failure_reason: &str,
    stdout: &str,
    _stderr: &str,
    parsed: &ParseOutcome,
    flag_format: Option<&str>,
) -> String {
    let mut out = String::new();
    out.push_str("# 84N PROCESSED OUTPUT\n\n");
    out.push_str(&format!("Capability: {}\n", capability_id));
    out.push_str(&format!("Operation: {}\n", operation_name));
    out.push_str(&format!("Status: {}\n", status));
    out.push_str(&format!("Exit: {}\n", exit_code));
    out.push_str(&format!("Duration: {}ms\n\n", duration_ms));

    if !failure_reason.trim().is_empty() {
        out.push_str("## Failure Reason\n");
        out.push_str(failure_reason.trim());
        out.push_str("\n\n");
    }

    // Findings by severity and category
    out.push_str("## Findings\n");
    if parsed.findings.is_empty() {
        out.push_str("(none)\n\n");
    } else {
        let mut by_severity: std::collections::BTreeMap<String, Vec<&ParsedFinding>> =
            std::collections::BTreeMap::new();
        for f in &parsed.findings {
            by_severity.entry(f.severity.clone()).or_default().push(f);
        }
        for severity in ["critical", "high", "medium", "low", "info"] {
            if let Some(findings) = by_severity.get(severity) {
                out.push_str(&format!(
                    "\n### {} ({})\n",
                    severity.to_uppercase(),
                    findings.len()
                ));
                for f in findings {
                    out.push_str(&format!("- [{}] {}\n", f.severity, f.title));
                    if !f.detail.trim().is_empty() {
                        out.push_str(&format!("  {}\n", f.detail.trim()));
                    }
                }
            }
        }
        out.push('\n');
    }

    // Assets grouped by kind (deduped by parser/normalizer)
    out.push_str("## Assets\n");
    if parsed.assets.is_empty() {
        out.push_str("(none)\n\n");
    } else {
        let mut by_kind: std::collections::BTreeMap<String, Vec<&ParsedAsset>> =
            std::collections::BTreeMap::new();
        for a in &parsed.assets {
            by_kind.entry(a.kind.clone()).or_default().push(a);
        }
        let order = [
            "url",
            "domain",
            "subdomain",
            "ip",
            "port",
            "service",
            "endpoint",
            "param",
            "cidr",
            "asn",
            "email",
            "credential",
            "secret",
            "technology",
            "file",
            "other",
        ];
        let mut kinds: Vec<String> = order
            .iter()
            .map(|s| s.to_string())
            .filter(|k| by_kind.contains_key(k))
            .collect();
        for k in by_kind.keys() {
            if !kinds.contains(k) {
                kinds.push(k.clone());
            }
        }
        for kind in kinds {
            if let Some(items) = by_kind.get(&kind) {
                out.push_str(&format!(
                    "\n### {} ({})\n",
                    kind.to_uppercase(),
                    items.len()
                ));
                for a in items {
                    let mut line = a.key.clone();
                    let host = a.attrs.get("host").and_then(|v| v.as_str()).unwrap_or("");
                    let port = a.attrs.get("port").and_then(|v| v.as_str()).unwrap_or("");
                    let svc = a
                        .attrs
                        .get("service")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let ver = a
                        .attrs
                        .get("version")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let state = a.attrs.get("state").and_then(|v| v.as_str()).unwrap_or("");
                    let statusv = a.attrs.get("status").and_then(|v| v.as_str()).unwrap_or("");
                    let mut meta: Vec<String> = vec![];
                    if !host.is_empty() && host != a.key {
                        meta.push(format!("host={}", host));
                    }
                    if !port.is_empty() {
                        meta.push(format!("port={}", port));
                    }
                    if !svc.is_empty() {
                        meta.push(format!("service={}", svc));
                    }
                    if !ver.is_empty() {
                        meta.push(format!("version={}", ver));
                    }
                    if !state.is_empty() {
                        meta.push(format!("state={}", state));
                    }
                    if !statusv.is_empty() {
                        meta.push(format!("status={}", statusv));
                    }
                    if !meta.is_empty() {
                        line.push_str("  ");
                        line.push_str(&meta.join(" "));
                    }
                    out.push_str("- ");
                    out.push_str(&line);
                    out.push('\n');
                }
            }
        }
        out.push('\n');
    }

    let mut meaningful = meaningful_lines(stdout)
        .into_iter()
        .filter(|l| {
            let t = l.trim();
            !(t.starts_with('[')
                && (t.contains("] running:")
                    || t.ends_with("] OK")
                    || t.contains("] FAILED")
                    || t.contains("] SKIP")))
        })
        .collect::<Vec<_>>();
    meaningful.sort();
    meaningful.dedup();
    let harvest = extract_harvest(stdout, flag_format);
    let flags = harvest
        .get("flags")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|v| v.as_str().map(|s| s.to_string()))
        .collect::<Vec<_>>();

    out.push_str("## Extracted Evidence\n");
    if meaningful.is_empty() {
        out.push_str("(no meaningful output extracted)\n\n");
    } else {
        let limit = 400usize;
        for line in meaningful.iter().take(limit) {
            out.push_str("- ");
            out.push_str(line);
            out.push('\n');
        }
        if meaningful.len() > limit {
            out.push_str(&format!(
                "- ... ({} more lines)\n",
                meaningful.len() - limit
            ));
        }
        out.push('\n');
    }

    if !flags.is_empty() {
        out.push_str("## Flag Candidates\n");
        for f in &flags {
            out.push_str("- ");
            out.push_str(f);
            out.push('\n');
        }
        out.push('\n');
    }

    let mut harvest_any = false;
    if let Some(obj) = harvest.as_object() {
        for (k, v) in obj {
            if k == "flags" {
                continue;
            }
            if v.as_array().map(|a| !a.is_empty()).unwrap_or(false) {
                harvest_any = true;
                break;
            }
        }
    }
    if harvest_any {
        out.push_str("## Harvest\n");
        if let Some(obj) = harvest.as_object() {
            let order = [
                "emails",
                "ips",
                "cidrs",
                "urls",
                "domains",
                "usernames",
                "passwords",
                "tokens",
                "jwts",
                "cookies",
                "session_ids",
                "hashes",
                "cves",
                "ports",
                "paths",
            ];
            for key in order {
                if let Some(items) = obj.get(key).and_then(|v| v.as_array()) {
                    if items.is_empty() {
                        continue;
                    }
                    let label = key.replace('_', " ").to_uppercase();
                    out.push_str(&format!("### {}\n", label));
                    for it in items.iter().take(200) {
                        if let Some(s) = it.as_str() {
                            out.push_str("- ");
                            out.push_str(s);
                            out.push('\n');
                        }
                    }
                    if items.len() > 200 {
                        out.push_str(&format!("- ... ({} more)\n", items.len() - 200));
                    }
                    out.push('\n');
                }
            }
        }
    }

    out.push_str("## Raw Output\n");
    let raw_trimmed = stdout.trim();
    if raw_trimmed.is_empty() {
        out.push_str("(empty)\n");
    } else {
        let max_chars = 20000usize;
        if raw_trimmed.chars().count() > max_chars {
            let snippet: String = raw_trimmed.chars().take(max_chars).collect();
            out.push_str(&snippet);
            out.push_str("\n... (truncated)\n");
        } else {
            out.push_str(raw_trimmed);
            out.push('\n');
        }
    }
    out
}

fn looks_like_url(s: &str) -> bool {
    s.starts_with("http://") || s.starts_with("https://")
}
fn looks_like_ip(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok())
}
fn looks_like_domain(s: &str) -> bool {
    if !s.contains('.') || s.contains(' ') || s.contains('/') || s.contains(':') {
        return false;
    }
    s.split('.')
        .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
}

pub fn extract_flag_tokens(raw: &str) -> Vec<String> {
    extract_flag_tokens_with_format(raw, None)
}

pub fn extract_flag_tokens_with_format(raw: &str, flag_format: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            let mut start = i;
            while start > 0
                && (bytes[start - 1].is_ascii_alphanumeric()
                    || bytes[start - 1] == b'_'
                    || bytes[start - 1] == b'-')
            {
                start -= 1;
            }
            let mut end = i + 1;
            while end < bytes.len() && bytes[end] != b'}' && end - i < 200 {
                end += 1;
            }
            if end < bytes.len() && bytes[end] == b'}' && i > start && end - i > 2 {
                let prefix = &raw[start..i];
                if prefix.chars().any(|c| c.is_ascii_alphabetic()) {
                    let token = raw[start..=end].to_string();
                    let dominated = token.to_lowercase();
                    let ok = if let Some(fmt) = flag_format {
                        let f = fmt.trim().to_lowercase();
                        if f.is_empty() {
                            true
                        } else {
                            let fp = f
                                .split('{')
                                .next()
                                .unwrap_or(&f)
                                .trim_end_matches('}')
                                .trim()
                                .to_string();
                            if fp.is_empty() {
                                true
                            } else {
                                dominated.starts_with(&(fp + "{")) || dominated.contains(&f)
                            }
                        }
                    } else {
                        true
                    };
                    if ok && !out.iter().any(|x: &String| x.eq_ignore_ascii_case(&token)) {
                        out.push(token);
                    }
                }
            }
        }
        i += 1;
    }
    out
}

pub fn extract_emails(raw: &str) -> Vec<String> {
    let re = regex::Regex::new(r"(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b").unwrap();
    let mut out: Vec<String> = Vec::new();
    for m in re.find_iter(raw) {
        let v = m.as_str().to_string();
        if !out.iter().any(|x| x.eq_ignore_ascii_case(&v)) {
            out.push(v);
        }
    }
    out
}

pub fn extract_ips(raw: &str) -> Vec<String> {
    let re = regex::Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap();
    let mut out: Vec<String> = Vec::new();
    for m in re.find_iter(raw) {
        let v = m.as_str().to_string();
        if v.split('.')
            .all(|p| p.parse::<u16>().map(|n| n <= 255).unwrap_or(false))
            && !out.contains(&v)
        {
            out.push(v);
        }
    }
    out
}

pub fn extract_cidrs(raw: &str) -> Vec<String> {
    let re = regex::Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}/(?:[0-9]|[1-2][0-9]|3[0-2])\b").unwrap();
    let mut out: Vec<String> = Vec::new();
    for m in re.find_iter(raw) {
        let v = m.as_str().to_string();
        if !out.contains(&v) {
            out.push(v);
        }
    }
    out
}

pub fn extract_urls(raw: &str) -> Vec<String> {
    let re = regex::Regex::new(r#"https?://[^\s\"'<>)]+"#).unwrap();
    let mut out: Vec<String> = Vec::new();
    for m in re.find_iter(raw) {
        let v = m
            .as_str()
            .trim_end_matches(['.', ',', ';', '"', '\'', ')', ']'])
            .to_string();
        if !out.contains(&v) {
            out.push(v);
        }
    }
    out
}

pub fn extract_domains(raw: &str) -> Vec<String> {
    let re =
        regex::Regex::new(r"(?i)\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b")
            .unwrap();
    let mut out: Vec<String> = Vec::new();
    for m in re.find_iter(raw) {
        let v = m.as_str().to_lowercase();
        if v.chars().all(|c| c.is_ascii_digit() || c == '.') {
            continue;
        }
        if !out.contains(&v) {
            out.push(v);
        }
    }
    out
}

fn push_unique(out: &mut Vec<String>, v: String) {
    let t = v.trim().to_string();
    if t.is_empty() {
        return;
    }
    if !out.iter().any(|x| x == &t) {
        out.push(t);
    }
}

fn extract_labeled(raw: &str, keys: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let ll = line.to_lowercase();
        for key in keys {
            let needles = [
                format!("{}:", key),
                format!("{}=", key),
                format!("{}\":", key),
                format!("\"{}\"", key),
            ];
            if !needles.iter().any(|n| ll.contains(n)) && !ll.contains(&format!("{} ", key)) {
                continue;
            }
            // key=value or key: value
            for sep in [":", "="] {
                if let Some(pos) = ll.find(&format!("{}{}", key, sep)) {
                    let rest = &line[pos + key.len() + 1..];
                    let val = rest
                        .trim()
                        .trim_matches('"')
                        .trim_matches('\'')
                        .trim_matches(',')
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .trim();
                    if val.len() >= 2 && val.len() <= 200 {
                        push_unique(&mut out, val.to_string());
                    }
                }
            }
        }
    }
    out
}

pub fn extract_usernames(raw: &str) -> Vec<String> {
    let mut out = extract_labeled(
        raw,
        &["username", "user", "login", "acct", "account", "email"],
    );
    // also user@host style
    let re =
        regex::Regex::new(r"(?i)\b([a-z0-9._\-]{2,32})@([a-z0-9.\-]+\.[a-z]{2,24})\b").unwrap();
    for c in re.captures_iter(raw) {
        push_unique(&mut out, c.get(1).unwrap().as_str().to_string());
    }
    out
}

pub fn extract_passwords(raw: &str) -> Vec<String> {
    let mut out = extract_labeled(raw, &["password", "passwd", "pass", "pwd"]);
    let re = regex::Regex::new(r#"(?i)(?:password|passwd|pwd|pass)\s*[:=]\s*([^\s"',;]{3,120})"#)
        .unwrap();
    for c in re.captures_iter(raw) {
        push_unique(&mut out, c.get(1).unwrap().as_str().to_string());
    }
    out
}

pub fn extract_tokens(raw: &str) -> Vec<String> {
    let mut out = extract_labeled(
        raw,
        &[
            "token",
            "api_key",
            "apikey",
            "access_token",
            "refresh_token",
            "secret",
            "authorization",
            "bearer",
        ],
    );
    let re = regex::Regex::new(
        r"(?i)\b(?:bearer\s+)?([a-z0-9_\-]{20,}\.[a-z0-9_\-]{10,}\.[a-z0-9_\-]{10,})\b",
    )
    .unwrap();
    for c in re.captures_iter(raw) {
        push_unique(&mut out, c.get(1).unwrap().as_str().to_string());
    }
    out
}

pub fn extract_jwts(raw: &str) -> Vec<String> {
    let re =
        regex::Regex::new(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")
            .unwrap();
    let mut out = Vec::new();
    for m in re.find_iter(raw) {
        push_unique(&mut out, m.as_str().to_string());
    }
    out
}

pub fn extract_cookies(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let re = regex::Regex::new(r"(?i)\b(set-cookie|cookie)\s*:\s*([^\r\n]+)").unwrap();
    for c in re.captures_iter(raw) {
        push_unique(&mut out, c.get(2).unwrap().as_str().trim().to_string());
    }
    let re2 = regex::Regex::new(
        r"(?i)\b(sessionid|phpsessid|jsessionid|aspsessionid|sid|auth|csrftoken)=([^;\s]{4,200})",
    )
    .unwrap();
    for c in re2.captures_iter(raw) {
        push_unique(
            &mut out,
            format!(
                "{}={}",
                c.get(1).unwrap().as_str(),
                c.get(2).unwrap().as_str()
            ),
        );
    }
    out
}

pub fn extract_session_ids(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let re = regex::Regex::new(r"(?i)\b(session[_-]?id|session|sid|phpsessid|jsessionid|aspsessionid)\s*[:=]\s*([A-Za-z0-9_\-]{6,200})").unwrap();
    for c in re.captures_iter(raw) {
        push_unique(&mut out, c.get(2).unwrap().as_str().to_string());
    }
    out
}

pub fn extract_hashes(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for pat in [
        r"\b[a-fA-F0-9]{32}\b",
        r"\b[a-fA-F0-9]{40}\b",
        r"\b[a-fA-F0-9]{64}\b",
        r"\$2[aby]\$[0-9]{2}\$[A-Za-z0-9./]{53}",
    ] {
        let re = regex::Regex::new(pat).unwrap();
        for m in re.find_iter(raw) {
            push_unique(&mut out, m.as_str().to_string());
        }
    }
    out
}

pub fn extract_cves(raw: &str) -> Vec<String> {
    let re = regex::Regex::new(r"(?i)\bCVE-\d{4}-\d{4,7}\b").unwrap();
    let mut out = Vec::new();
    for m in re.find_iter(raw) {
        push_unique(&mut out, m.as_str().to_uppercase());
    }
    out
}

pub fn extract_ports(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let re =
        regex::Regex::new(r"(?m)\b(\d{1,5})/(tcp|udp)\b(?:\s+open\s+([A-Za-z0-9._\-]+))?").unwrap();
    for c in re.captures_iter(raw) {
        let port = c.get(1).unwrap().as_str();
        let proto = c.get(2).unwrap().as_str();
        let svc = c.get(3).map(|m| m.as_str()).unwrap_or("");
        let mut s = format!("{}/{}", port, proto);
        if !svc.is_empty() {
            s.push(' ');
            s.push_str(svc);
        }
        push_unique(&mut out, s);
    }
    out
}

pub fn extract_paths(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let re = regex::Regex::new(r#"(?m)(?:^|[\s"'=])((?:/[A-Za-z0-9._\-]+){2,}/?)"#).unwrap();
    for c in re.captures_iter(raw) {
        let v = c.get(1).unwrap().as_str().to_string();
        if v.starts_with("/usr/")
            || v.starts_with("/bin/")
            || v.starts_with("/etc/")
            || v.starts_with("/home/")
            || v.starts_with("/var/")
            || v.starts_with("/tmp/")
            || v.starts_with("/opt/")
            || v.starts_with("/proc/")
        {
            continue;
        }
        push_unique(&mut out, v);
    }
    out
}

pub fn extract_harvest(raw: &str, flag_format: Option<&str>) -> serde_json::Value {
    serde_json::json!({
        "flags": extract_flag_tokens_with_format(raw, flag_format),
        "emails": extract_emails(raw),
        "ips": extract_ips(raw),
        "cidrs": extract_cidrs(raw),
        "urls": extract_urls(raw),
        "domains": extract_domains(raw),
        "usernames": extract_usernames(raw),
        "passwords": extract_passwords(raw),
        "tokens": extract_tokens(raw),
        "jwts": extract_jwts(raw),
        "cookies": extract_cookies(raw),
        "session_ids": extract_session_ids(raw),
        "hashes": extract_hashes(raw),
        "cves": extract_cves(raw),
        "ports": extract_ports(raw),
        "paths": extract_paths(raw),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_banner_line() {
        assert!(is_banner_line("[INF] templates loaded"));
        assert!(!is_banner_line("https://example.com"));
    }
}
