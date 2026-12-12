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
    if l.is_empty() { return true; }
    let banner_markers = [
        "nuclei", "projectdiscovery", "httpx", "naabu", "subfinder", "dnsx", "katana",
        "________", "\\____", "/_/", "v2.", "v3.", "current version", "templates loaded",
        "[inf]", "[wrn]", "[dbg]", "loading", "powered by", "community templates",
        "developer team", "start time:", "nmap scan report for", "nmap done:", "scanned in",
        "_http-title:", "did not follow redirect"
    ];
    if l.starts_with("____") || l.starts_with("\\____") || l.starts_with("/___") || l.starts_with("/_/") { return true; }
    if l.starts_with('[') && (l.contains("[inf]") || l.contains("[wrn]") || l.contains("[dbg]")) { return true; }
    // garbled/control chars
    let weird = line.chars().filter(|c| c.is_control() && *c != '\n' && *c != '\t').count();
    if weird > 0 { return true; }
    let printable = line.chars().filter(|c| c.is_ascii_graphic() || *c == ' ').count();
    if !line.is_empty() && printable * 100 / line.chars().count().max(1) < 70 { return true; }
    banner_markers.iter().any(|m| l.contains(m)) && (l.len() < 160 || l.starts_with('[') || l.contains("templates") || l.contains("developer"))
}

pub fn is_noise_line(line: &str) -> bool {
    let t = line.trim();
    if t.is_empty() { return true; }
    if is_banner_line(t) { return true; }
    let l = t.to_lowercase();
    // shell/provider chatter and command markers
    if l.starts_with("### provider") || l.starts_with("### cmd") || l.starts_with("### end provider") { return true; }
    if l.starts_with("[") && (l.contains("] running") || l.ends_with("] ok") || l.contains("] failed") || l.contains("] skip")) { return true; }
    if l.starts_with("usage:") || l.starts_with("error:") || l.starts_with("warning:") { return true; }
    if t.chars().all(|c| !c.is_alphanumeric()) { return true; }
    false
}

pub fn meaningful_lines(raw: &str) -> Vec<String> {
    raw.lines()
        .map(|l| l.trim_end().to_string())
        .filter(|l| {
            let t = l.trim();
            if t.is_empty() { return false; }
            if is_noise_line(t) { return false; }
            // keep actual useful lines
            if looks_like_url(t) || looks_like_ip(t) || looks_like_domain(t) { return true; }
            if t.starts_with('{') || t.starts_with('[') { return true; }
            if t.contains("/tcp") || t.contains("/udp") { return true; }
            if t.to_lowercase().contains("open") && t.contains('/') { return true; }
            if t.starts_with('|') { return false; } // raw script detail is parsed; avoid noisy leftovers
            // drop very short or mostly punctuation leftovers
            let letters = t.chars().filter(|c| c.is_alphanumeric()).count();
            letters >= 4
        })
        .collect()
}

pub fn has_meaningful_output(stdout: &str, parsed: &ParseOutcome) -> bool {
    if !parsed.findings.is_empty() || !parsed.assets.is_empty() { return true; }
    if !extract_flag_tokens(stdout).is_empty() { return true; }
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

pub fn build_processed_text(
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
        let mut by_severity: std::collections::BTreeMap<String, Vec<&ParsedFinding>> = std::collections::BTreeMap::new();
        for f in &parsed.findings {
            by_severity.entry(f.severity.clone()).or_default().push(f);
        }
        for severity in ["critical", "high", "medium", "low", "info"] {
            if let Some(findings) = by_severity.get(severity) {
                out.push_str(&format!("\n### {} ({})\n", severity.to_uppercase(), findings.len()));
                for f in findings {
                    out.push_str(&format!("- [{}] {}\n", f.severity, f.title));
                    if !f.detail.trim().is_empty() { out.push_str(&format!("  {}\n", f.detail.trim())); }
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
        let mut by_kind: std::collections::BTreeMap<String, Vec<&ParsedAsset>> = std::collections::BTreeMap::new();
        for a in &parsed.assets { by_kind.entry(a.kind.clone()).or_default().push(a); }
        let order = ["url","domain","subdomain","ip","port","service","endpoint","param","cidr","asn","email","credential","secret","technology","file","other"];
        let mut kinds: Vec<String> = order.iter().map(|s| s.to_string()).filter(|k| by_kind.contains_key(k)).collect();
        for k in by_kind.keys() { if !kinds.contains(k) { kinds.push(k.clone()); } }
        for kind in kinds {
            if let Some(items) = by_kind.get(&kind) {
                out.push_str(&format!("\n### {} ({})\n", kind.to_uppercase(), items.len()));
                for a in items {
                    let mut line = a.key.clone();
                    let host = a.attrs.get("host").and_then(|v| v.as_str()).unwrap_or("");
                    let port = a.attrs.get("port").and_then(|v| v.as_str()).unwrap_or("");
                    let svc = a.attrs.get("service").and_then(|v| v.as_str()).unwrap_or("");
                    let ver = a.attrs.get("version").and_then(|v| v.as_str()).unwrap_or("");
                    let state = a.attrs.get("state").and_then(|v| v.as_str()).unwrap_or("");
                    let statusv = a.attrs.get("status").and_then(|v| v.as_str()).unwrap_or("");
                    let mut meta: Vec<String> = vec![];
                    if !host.is_empty() && host != a.key { meta.push(format!("host={}", host)); }
                    if !port.is_empty() { meta.push(format!("port={}", port)); }
                    if !svc.is_empty() { meta.push(format!("service={}", svc)); }
                    if !ver.is_empty() { meta.push(format!("version={}", ver)); }
                    if !state.is_empty() { meta.push(format!("state={}", state)); }
                    if !statusv.is_empty() { meta.push(format!("status={}", statusv)); }
                    if !meta.is_empty() { line.push_str("  "); line.push_str(&meta.join(" ")); }
                    out.push_str("- "); out.push_str(&line); out.push('\n');
                }
            }
        }
        out.push('\n');
    }

    let mut meaningful = meaningful_lines(stdout)
        .into_iter()
        .filter(|l| {
            let t = l.trim();
            !(t.starts_with('[') && (t.contains("] running:") || t.ends_with("] OK") || t.contains("] FAILED") || t.contains("] SKIP")))
        })
        .collect::<Vec<_>>();
    meaningful.sort();
    meaningful.dedup();
    let flags = extract_flag_tokens(stdout);

    // If parser found nothing, show cleaned evidence lines (no banners/status chatter)
    if parsed.assets.is_empty() && parsed.findings.is_empty() {
        out.push_str("## Extracted Evidence\n");
        if meaningful.is_empty() {
            out.push_str("(no meaningful output extracted)\n\n");
        } else {
            for line in &meaningful {
                out.push_str("- ");
                out.push_str(line);
                out.push('\n');
            }
            out.push('\n');
        }
    }

    if !flags.is_empty() {
        out.push_str("## Flag Candidates\n");
        for f in flags {
            out.push_str("- ");
            out.push_str(&f);
            out.push('\n');
        }
        out.push('\n');
    }

    out.push_str("## Raw Evidence\n");
    out.push_str("Raw stdout/stderr and action artifact files are preserved in run artifacts.\n");
    out
}


fn looks_like_url(s: &str) -> bool { s.starts_with("http://") || s.starts_with("https://") }
fn looks_like_ip(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok())
}
fn looks_like_domain(s: &str) -> bool {
    if !s.contains('.') || s.contains(' ') || s.contains('/') || s.contains(':') { return false; }
    s.split('.').all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
}

fn extract_flag_tokens(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            let mut start = i;
            while start > 0 && (bytes[start-1].is_ascii_alphanumeric() || bytes[start-1] == b'_' || bytes[start-1] == b'-') { start -= 1; }
            let mut end = i+1;
            while end < bytes.len() && bytes[end] != b'}' && end - i < 140 { end += 1; }
            if end < bytes.len() && bytes[end] == b'}' && i > start && end - i > 3 {
                let prefix = &raw[start..i];
                if prefix.chars().any(|c| c.is_ascii_alphabetic()) {
                    let token = raw[start..=end].to_string();
                    if !out.contains(&token) { out.push(token); }
                }
            }
        }
        i += 1;
    }
    out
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
