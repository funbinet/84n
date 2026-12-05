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
    ];
    // treat obvious banner/decor lines as noise
    if l.starts_with("____") || l.starts_with("\\____") || l.starts_with("/___") || l.starts_with("/_/") { return true; }
    if l.starts_with('[') && (l.contains("[inf]") || l.contains("[wrn]") || l.contains("[dbg]")) { return true; }
    banner_markers.iter().any(|m| l.contains(m)) && (l.len() < 120 || l.starts_with('[') || l.contains("templates"))
}

pub fn meaningful_lines(raw: &str) -> Vec<String> {
    raw.lines()
        .map(|l| l.trim_end().to_string())
        .filter(|l| {
            let t = l.trim();
            if t.is_empty() { return false; }
            // keep actual URLs/IPs/domains/json lines
            if looks_like_url(t) || looks_like_ip(t) || looks_like_domain(t) { return true; }
            if t.starts_with('{') || t.starts_with('[') { return true; }
            // drop obvious banners/noise
            !is_banner_line(t)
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
    let mut out = String::new();
    out.push_str("# 84N RUN OUTPUT\n\n");
    out.push_str(&format!("Capability: {}\n", capability_id));
    out.push_str(&format!("Operation: {}\n", operation_name));
    out.push_str(&format!("Provider: {}\n", provider));
    out.push_str(&format!("Status: {}\n", status));
    out.push_str(&format!("Exit: {}\n", exit_code));
    out.push_str(&format!("Duration: {}ms\n\n", duration_ms));

    out.push_str("## Command\n");
    out.push_str(command_preview);
    out.push_str("\n\n");

    if !failure_reason.trim().is_empty() {
        out.push_str("## Failure Reason\n");
        out.push_str(failure_reason.trim());
        out.push_str("\n\n");
    }

    out.push_str("## Findings\n");
    if parsed.findings.is_empty() {
        out.push_str("(none)\n\n");
    } else {
        for f in &parsed.findings {
            render_finding(&mut out, f);
        }
        out.push('\n');
    }

    out.push_str("## Assets\n");
    if parsed.assets.is_empty() {
        out.push_str("(none)\n\n");
    } else {
        for a in &parsed.assets {
            render_asset(&mut out, a);
        }
        out.push('\n');
    }

    let mut meaningful = meaningful_lines(stdout);
    meaningful.sort();
    meaningful.dedup();
    let flags = extract_flag_tokens(stdout);
    out.push_str("## Processed Output\n");
    if meaningful.is_empty() {
        out.push_str("(no meaningful output extracted; raw evidence preserved in run artifacts)\n\n");
    } else {
        for line in &meaningful {
            out.push_str("- ");
            out.push_str(line);
            out.push('\n');
        }
        out.push('\n');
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

    if !stderr.trim().is_empty() {
        out.push_str("## Stderr\n");
        out.push_str(stderr.trim());
        out.push_str("\n\n");
    }

    out.push_str("## Raw Evidence\n");
    out.push_str("Raw stdout/stderr are preserved in run artifacts (raw/stdout.txt, raw/stderr.txt). This processed output is derived and may be edited.\n");
    out
}

fn render_finding(out: &mut String, f: &ParsedFinding) {
    out.push_str(&format!("- [{}] {}", f.severity, f.title));
    if !f.detail.trim().is_empty() {
        out.push_str(": ");
        out.push_str(f.detail.trim());
    }
    out.push('\n');
}

fn render_asset(out: &mut String, a: &ParsedAsset) {
    out.push_str(&format!("- {} {}", a.kind, a.key));
    if let Some(host) = a.attrs.get("host").and_then(|v| v.as_str()) {
        out.push_str(&format!(" host={}", host));
    }
    if let Some(port) = a.attrs.get("port").and_then(|v| v.as_str()) {
        out.push_str(&format!(" port={}", port));
    }
    out.push('\n');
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
