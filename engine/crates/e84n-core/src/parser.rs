use std::collections::BTreeMap;
use crate::model::{ParseOutcome, ParsedAsset, ParsedFinding};

pub fn parse(parser: &str, raw: &str) -> ParseOutcome {
    match parser.trim().to_lowercase().as_str() {
        "json" => parse_json(raw),
        "jsonl" => parse_jsonl(raw),
        "nmap" => parse_nmap(raw),
        _ => parse_lines(raw),
    }
}

fn parse_lines(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') { continue; }
        if let Some(asset) = classify_line_asset(t) {
            out.assets.push(asset);
            continue;
        }
        // extract URL inside line
        if let Some(url) = extract_url(t) {
            out.assets.push(ParsedAsset { kind: "url".to_string(), key: url, attrs: BTreeMap::from([("source".to_string(), serde_json::Value::String("line".to_string()))]) });
            continue;
        }
        // nmap-like open port line fallback
        if let Some(a) = parse_nmap_port_line(t) { out.assets.push(a); continue; }
        // flag-like token
        if let Some(flag) = extract_flag_token(t) {
            out.findings.push(ParsedFinding {
                title: "Flag candidate".to_string(),
                detail: flag,
                severity: "high".to_string(),
                confidence: 0.7,
                mitre: vec![],
                attrs: BTreeMap::new(),
            });
            continue;
        }
        out.unparsed_count += 1;
    }
    out
}

fn parse_json(raw: &str) -> ParseOutcome {
    let trimmed = raw.trim();
    if trimmed.is_empty() { return ParseOutcome::default(); }
    // handle JSONL content passed as json
    if trimmed.lines().filter(|l| !l.trim().is_empty()).count() > 1 && trimmed.lines().all(|l| { let t=l.trim(); t.is_empty() || t.starts_with('{') || t.starts_with('[') }) && serde_json::from_str::<serde_json::Value>(trimmed).is_err() {
        return parse_jsonl(trimmed);
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return parse_lines(raw);
    };
    let mut out = ParseOutcome::default();
    ingest_json_value(&value, &mut out);
    out
}

fn parse_jsonl(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    let mut any = false;
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() { continue; }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
            any = true;
            ingest_json_value(&v, &mut out);
        } else {
            let mut line_out = parse_lines(t);
            out.assets.append(&mut line_out.assets);
            out.findings.append(&mut line_out.findings);
            out.unparsed_count += line_out.unparsed_count;
        }
    }
    if !any && out.assets.is_empty() && out.findings.is_empty() {
        return parse_lines(raw);
    }
    out
}

fn parse_nmap(raw: &str) -> ParseOutcome {
    let mut out = parse_lines(raw);
    for line in raw.lines() {
        let t = line.trim();
        if let Some(a) = parse_nmap_port_line(t) { out.assets.push(a); }
        if t.starts_with("Nmap scan report for ") {
            let host = t.trim_start_matches("Nmap scan report for ").trim().to_string();
            if !host.is_empty() { out.assets.push(ParsedAsset { kind: "host".into(), key: host, attrs: BTreeMap::new() }); }
        }
    }
    out
}

fn parse_nmap_port_line(line: &str) -> Option<ParsedAsset> {
    // 80/tcp open http
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 3 { return None; }
    let port_proto = parts[0];
    let state = parts[1];
    if !port_proto.contains('/') { return None; }
    if !matches!(state, "open" | "open|filtered" | "filtered") { return None; }
    let mut attrs = BTreeMap::new();
    attrs.insert("state".into(), serde_json::Value::String(state.to_string()));
    if let Some(service) = parts.get(2) { attrs.insert("service".into(), serde_json::Value::String((*service).to_string())); }
    Some(ParsedAsset { kind: "port".into(), key: port_proto.to_string(), attrs })
}

fn ingest_json_value(value: &serde_json::Value, out: &mut ParseOutcome) {
    match value {
        serde_json::Value::Array(items) => { for item in items { ingest_json_value(item, out); } }
        serde_json::Value::Object(obj) => {
            // nuclei style
            if obj.get("template-id").is_some() || obj.get("templateID").is_some() || obj.get("matched-at").is_some() || obj.get("matched_at").is_some() {
                let title = obj.get("template-id").or_else(|| obj.get("templateID")).and_then(|v| v.as_str()).unwrap_or("nuclei finding").to_string();
                let matched = obj.get("matched-at").or_else(|| obj.get("matched_at")).or_else(|| obj.get("host")).and_then(|v| v.as_str()).unwrap_or("").to_string();
                let severity = obj.get("info").and_then(|i| i.get("severity")).and_then(|v| v.as_str())
                    .or_else(|| obj.get("severity").and_then(|v| v.as_str())).unwrap_or("info").to_string();
                out.findings.push(ParsedFinding { title, detail: matched.clone(), severity, confidence: 0.9, mitre: vec![], attrs: BTreeMap::new() });
                if !matched.is_empty() { out.assets.push(ParsedAsset { kind: if looks_like_url(&matched) { "url".into() } else { "host".into() }, key: matched, attrs: BTreeMap::new() }); }
                return;
            }

            // explicit asset
            if let (Some(kind), Some(key)) = (obj.get("kind").and_then(|v| v.as_str()), obj.get("key").and_then(|v| v.as_str())) {
                let mut attrs = BTreeMap::new();
                for (k,v) in obj.iter() { if k != "kind" && k != "key" { attrs.insert(k.clone(), v.clone()); } }
                out.assets.push(ParsedAsset { kind: kind.to_string(), key: key.to_string(), attrs });
                return;
            }

            // explicit finding
            if let Some(title) = obj.get("title").and_then(|v| v.as_str()).or_else(|| obj.get("name").and_then(|v| v.as_str())) {
                if let Some(detail) = obj.get("detail").and_then(|v| v.as_str()).or_else(|| obj.get("description").and_then(|v| v.as_str())).or_else(|| obj.get("matched-at").and_then(|v| v.as_str())) {
                    out.findings.push(ParsedFinding {
                        title: title.to_string(),
                        detail: detail.to_string(),
                        severity: obj.get("severity").and_then(|v| v.as_str()).unwrap_or("info").to_string(),
                        confidence: obj.get("confidence").and_then(|v| v.as_f64()).unwrap_or(0.5) as f32,
                        mitre: obj.get("mitre").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default(),
                        attrs: BTreeMap::new(),
                    });
                    return;
                }
            }

            // common url/host/ip fields
            let mut found = false;
            for (field, kind) in [("url","url"),("matched-at","url"),("host","host"),("ip","ip"),("domain","domain"),("input","url")] {
                if let Some(v) = obj.get(field).and_then(|v| v.as_str()) {
                    let v = v.trim();
                    if !v.is_empty() && (kind != "url" || looks_like_url(v) || looks_like_domain(v)) {
                        out.assets.push(ParsedAsset { kind: kind.to_string(), key: v.to_string(), attrs: BTreeMap::new() });
                        found = true;
                    }
                }
            }
            if let Some(port) = obj.get("port") {
                let port_s = port.as_i64().map(|n| n.to_string()).or_else(|| port.as_str().map(|s| s.to_string()));
                if let Some(p) = port_s {
                    let host = obj.get("host").or_else(|| obj.get("ip")).and_then(|v| v.as_str()).unwrap_or("");
                    let key = if host.is_empty() { p.clone() } else { format!("{}:{}", host, p) };
                    let mut attrs = BTreeMap::new(); attrs.insert("port".into(), serde_json::Value::String(p));
                    out.assets.push(ParsedAsset { kind: "service".into(), key, attrs });
                    found = true;
                }
            }
            if let Some(assets) = obj.get("assets").and_then(|v| v.as_array()) { for a in assets { ingest_json_value(a, out); } found = true; }
            if let Some(findings) = obj.get("findings").and_then(|v| v.as_array()) { for f in findings { ingest_json_value(f, out); } found = true; }
            if !found { out.unparsed_count += 1; }
        }
        _ => out.unparsed_count += 1,
    }
}

fn classify_line_asset(t: &str) -> Option<ParsedAsset> {
    if looks_like_url(t) { return Some(ParsedAsset { kind: "url".into(), key: t.to_string(), attrs: BTreeMap::new() }); }
    if looks_like_ip(t) { return Some(ParsedAsset { kind: "ip".into(), key: t.to_string(), attrs: BTreeMap::new() }); }
    if looks_like_host_port(t) { return Some(ParsedAsset { kind: "service".into(), key: t.to_string(), attrs: BTreeMap::new() }); }
    if looks_like_domain(t) { return Some(ParsedAsset { kind: "domain".into(), key: t.to_string(), attrs: BTreeMap::new() }); }
    if looks_like_email(t) { return Some(ParsedAsset { kind: "email".into(), key: t.to_string(), attrs: BTreeMap::new() }); }
    if looks_like_cve(t) { return Some(ParsedAsset { kind: "cve".into(), key: t.to_uppercase(), attrs: BTreeMap::new() }); }
    None
}

fn extract_url(t: &str) -> Option<String> {
    for token in t.split_whitespace() {
        let tok = token.trim_matches(|c: char| "\"'()[]<>,;".contains(c));
        if looks_like_url(tok) { return Some(tok.to_string()); }
    }
    None
}

fn extract_flag_token(t: &str) -> Option<String> {
    // generic CTF-like token: PREFIX{...}
    let bytes = t.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            // walk back for prefix
            let mut start = i;
            while start > 0 && (bytes[start-1].is_ascii_alphanumeric() || bytes[start-1] == b'_' || bytes[start-1] == b'-') { start -= 1; }
            let mut end = i+1;
            while end < bytes.len() && bytes[end] != b'}' && end - i < 140 { end += 1; }
            if end < bytes.len() && bytes[end] == b'}' && i > start && end - i > 3 {
                let prefix = &t[start..i];
                if prefix.chars().any(|c| c.is_ascii_alphabetic()) {
                    return Some(t[start..=end].to_string());
                }
            }
        }
        i += 1;
    }
    None
}

fn looks_like_url(s: &str) -> bool { s.starts_with("http://") || s.starts_with("https://") }
fn looks_like_ip(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok())
}
fn looks_like_domain(s: &str) -> bool {
    if !s.contains('.') || s.contains(' ') || s.contains('/') || s.contains(':') || s.contains('@') { return false; }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() < 2 { return false; }
    parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        && parts.last().map(|t| t.len() >= 2 && t.chars().all(|c| c.is_ascii_alphabetic())).unwrap_or(false)
}
fn looks_like_host_port(s: &str) -> bool {
    if let Some((host, port)) = s.rsplit_once(':') {
        if !port.chars().all(|c| c.is_ascii_digit()) { return false; }
        return looks_like_ip(host) || looks_like_domain(host) || host == "localhost";
    }
    false
}
fn looks_like_email(s: &str) -> bool {
    if s.contains(' ') || !s.contains('@') || !s.contains('.') { return false; }
    let mut parts = s.split('@');
    let a = parts.next().unwrap_or("");
    let b = parts.next().unwrap_or("");
    !a.is_empty() && looks_like_domain(b) && parts.next().is_none()
}
fn looks_like_cve(s: &str) -> bool {
    let u = s.to_uppercase();
    u.starts_with("CVE-") && u.len() >= 10
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lines_urls() {
        let out = parse("lines", "https://example.com\nnot-a-url\n");
        assert_eq!(out.assets.len(), 1);
        assert_eq!(out.unparsed_count, 1);
    }

    #[test]
    fn parses_json_assets_findings() {
        let raw = r#"{"assets":[{"kind":"url","key":"https://a.com"}],"findings":[{"title":"X","detail":"d","severity":"low"}]}"#;
        let out = parse("json", raw);
        assert_eq!(out.assets.len(), 1);
        assert_eq!(out.findings.len(), 1);
    }

    #[test]
    fn parses_jsonl() {
        let raw = "{\"host\":\"a.example.com\"}\n{\"url\":\"https://b.example.com\"}\n";
        let out = parse("jsonl", raw);
        assert_eq!(out.assets.len(), 2);
    }

    #[test]
    fn extracts_flag_candidate() {
        let out = parse("lines", "found FLAG{hello_world}\n");
        assert_eq!(out.findings.len(), 1);
        assert!(out.findings[0].detail.contains("FLAG{hello_world}"));
    }
}
