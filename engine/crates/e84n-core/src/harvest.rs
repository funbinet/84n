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

    let meaningful = meaningful_lines(stdout);
    out.push_str("## Processed Output\n");
    if meaningful.is_empty() {
        out.push_str("(no meaningful output extracted; raw output preserved)\n\n");
    } else {
        for line in &meaningful {
            out.push_str("- ");
            out.push_str(line);
            out.push('\n');
        }
        out.push('\n');
    }

    out.push_str("## Raw Evidence\n");
    out.push_str("Raw stdout/stderr are preserved in run artifacts. This processed report is derived from raw output.\n\n");

    if !stderr.trim().is_empty() {
        out.push_str("## Stderr\n");
        out.push_str(stderr.trim());
        out.push_str("\n\n");
    }

    out.push_str("## Raw Stdout\n");
    if stdout.trim().is_empty() {
        out.push_str("(empty)\n");
    } else {
        out.push_str(stdout);
        if !stdout.ends_with('\n') { out.push('\n'); }
    }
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
