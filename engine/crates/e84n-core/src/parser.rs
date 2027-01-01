use crate::model::{ParseOutcome, ParsedAsset, ParsedFinding};
use std::collections::BTreeMap;

pub fn parse(parser: &str, raw: &str) -> ParseOutcome {
    parse_with_tool(parser, raw, None)
}

pub fn parse_with_tool(parser: &str, raw: &str, tool_hint: Option<&str>) -> ParseOutcome {
    let p = parser.trim().to_lowercase();
    let tool = tool_hint.map(|s| s.to_lowercase());

    // Tool-specific parsers take precedence
    if let Some(t) = &tool {
        match t.as_str() {
            "httpx" => return parse_httpx_json(raw),
            "naabu" => return parse_naabu_json(raw),
            "nuclei" => return parse_nuclei_json(raw),
            "subfinder" => return parse_subfinder_jsonl(raw),
            "amass" => return parse_amass_json(raw),
            "dnsx" => return parse_dnsx_json(raw),
            "findomain" => return parse_findomain_json(raw),
            "assetfinder" => return parse_assetfinder_lines(raw),
            "shuffledns" => return parse_shuffledns_json(raw),
            "puredns" => return parse_puredns_json(raw),
            "gobuster" => return parse_gobuster_json(raw),
            "masscan" => return parse_masscan_json(raw),
            "nmap" | "nmap_xml" => return parse_nmap_xml(raw),
            "whatweb" => return parse_whatweb_json(raw),
            "webanalyze" => return parse_webanalyze_json(raw),
            "wafw00f" => return parse_wafw00f_json(raw),
            "tlsx" => return parse_tlsx_json(raw),
            "openssl" => return parse_openssl_lines(raw),
            "theharvester" => return parse_theharvester_json(raw),
            "sherlock" => return parse_sherlock_json(raw),
            "katana" => return parse_katana_jsonl(raw),
            "gospider" => return parse_gospider_json(raw),
            "waybackurls" => return parse_waybackurls_lines(raw),
            "gau" => return parse_gau_jsonl(raw),
            "exiftool" => return parse_exiftool_json(raw),
            "gitleaks" => return parse_gitleaks_json(raw),
            "trufflehog" => return parse_trufflehog_json(raw),
            "subzy" => return parse_subzy_json(raw),
            "gowitness" => return parse_gowitness_json(raw),
            "ffuf" => return parse_ffuf_json(raw),
            "arjun" => return parse_arjun_json(raw),
            "crtndstry" => return parse_crtndstry_lines(raw),
            "sublist3r" => return parse_sublist3r_lines(raw),
            "dig" => return parse_dig_lines(raw),
            "whois" => return parse_whois_lines(raw),
            "dnsrecon" => return parse_dnsrecon_json(raw),
            "asnmap" => return parse_asnmap_json(raw),
            "awscli" => return parse_awscli_json(raw),
            "gsutil" => return parse_gsutil_json(raw),
            "az" => return parse_az_json(raw),
            "curl" => return parse_curl_json(raw),
            "jq" => return parse_jq_json(raw),
            _ => {}
        }
    }

    // Fallback to generic parsers
    match p.as_str() {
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
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some(asset) = classify_line_asset(t) {
            out.assets.push(asset);
            continue;
        }
        // extract URL inside line
        if let Some(url) = extract_url(t) {
            out.assets.push(ParsedAsset {
                kind: "url".to_string(),
                key: url,
                attrs: BTreeMap::from([(
                    "source".to_string(),
                    serde_json::Value::String("line".to_string()),
                )]),
            });
            continue;
        }
        // nmap-like open port line fallback
        if let Some(a) = parse_nmap_port_line(t, "") {
            out.assets.push(a);
            continue;
        }
        // flag-like token
        if let Some(flag) = extract_flag_token(t) {
            let flag_evidence = flag.clone();
            let flag_detail = flag.clone();
            out.findings.push(ParsedFinding {
                title: "Flag candidate".to_string(),
                detail: flag_detail,
                severity: "high".to_string(),
                confidence: 0.7,
                mitre: vec![],
                category: "info_leak".to_string(),
                references: vec![],
                evidence: flag_evidence,
                asset_ref: String::new(),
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
    if trimmed.is_empty() {
        return ParseOutcome::default();
    }
    // handle JSONL content passed as json
    if trimmed.lines().filter(|l| !l.trim().is_empty()).count() > 1
        && trimmed.lines().all(|l| {
            let t = l.trim();
            t.is_empty() || t.starts_with('{') || t.starts_with('[')
        })
        && serde_json::from_str::<serde_json::Value>(trimmed).is_err()
    {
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
        if t.is_empty() {
            continue;
        }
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
    let mut out = ParseOutcome::default();
    let mut current_host: String = String::new();
    for line in raw.lines() {
        let t = line.trim_end();
        let tt = t.trim();
        if tt.is_empty() {
            continue;
        }
        if let Some(rest) = tt.strip_prefix("Nmap scan report for ") {
            current_host = rest.trim().to_string();
            if !current_host.is_empty() {
                out.assets.push(ParsedAsset {
                    kind: "host".into(),
                    key: current_host.clone(),
                    attrs: BTreeMap::new(),
                });
            }
            continue;
        }
        if let Some(a) = parse_nmap_port_line(tt, &current_host) {
            out.assets.push(a);
            continue;
        }
        // capture useful service/script details
        let lower = tt.to_lowercase();
        if lower.starts_with("| ssh-hostkey:")
            || lower.starts_with("|_ssh-hostkey:")
            || lower.starts_with("| ssh-")
            || lower.starts_with("|_ssh-")
        {
            out.assets.push(ParsedAsset {
                kind: "ssh_key".into(),
                key: tt
                    .trim_start_matches('|')
                    .trim_start_matches('_')
                    .trim()
                    .to_string(),
                attrs: host_attr(&current_host),
            });
            continue;
        }
        if lower.contains("bind.version")
            || lower.contains("id.server")
            || lower.contains("dns-nsid")
        {
            out.findings.push(ParsedFinding {
                title: "DNS service metadata".into(),
                detail: tt
                    .trim_start_matches('|')
                    .trim_start_matches('_')
                    .trim()
                    .to_string(),
                severity: "info".into(),
                confidence: 0.8,
                mitre: vec![],
                category: "service".into(),
                references: vec![],
                evidence: tt.to_string(),
                asset_ref: current_host.clone(),
                attrs: BTreeMap::new(),
            });
            continue;
        }
        if lower.starts_with("| ssl-cert:")
            || lower.starts_with("|_ssl-cert:")
            || lower.starts_with("| http-title:")
            || lower.starts_with("|_http-title:")
            || lower.starts_with("| banner:")
            || lower.starts_with("|_banner:")
        {
            let detail = tt
                .trim_start_matches('|')
                .trim_start_matches('_')
                .trim()
                .to_string();
            out.assets.push(ParsedAsset {
                kind: "service_info".into(),
                key: detail,
                attrs: host_attr(&current_host),
            });
            continue;
        }
        if tt.starts_with("|") || tt.starts_with("|_") {
            // keep other script output as evidence assets only when meaningful
            let detail = tt
                .trim_start_matches('|')
                .trim_start_matches('_')
                .trim()
                .to_string();
            if detail.len() > 6 && !lower.contains("warning") {
                out.assets.push(ParsedAsset {
                    kind: "service_info".into(),
                    key: detail,
                    attrs: host_attr(&current_host),
                });
            }
            continue;
        }
        if tt.starts_with("SF-Port")
            || tt.starts_with("SF:")
            || tt.starts_with("Fingerprint-Strings:")
            || tt.starts_with("Service Info:")
            || tt.starts_with("OS details:")
            || tt.starts_with("Running:")
            || tt.starts_with("Device type:")
        {
            out.assets.push(ParsedAsset {
                kind: "service_info".into(),
                key: tt.to_string(),
                attrs: host_attr(&current_host),
            });
            continue;
        }
        // fallback to generic line parsing for URLs/hosts/ips
        if looks_like_url(tt) || looks_like_ip(tt) || looks_like_domain(tt) {
            let kind = if looks_like_url(tt) {
                "url"
            } else if looks_like_ip(tt) {
                "ip"
            } else {
                "domain"
            };
            out.assets.push(ParsedAsset {
                kind: kind.into(),
                key: tt.to_string(),
                attrs: BTreeMap::new(),
            });
        }
    }
    if out.assets.is_empty() && out.findings.is_empty() {
        return parse_lines(raw);
    }
    out
}

fn host_attr(host: &str) -> BTreeMap<String, serde_json::Value> {
    let mut attrs = BTreeMap::<String, serde_json::Value>::new();
    if !host.trim().is_empty() {
        attrs.insert(
            "host".into(),
            serde_json::Value::String(host.trim().to_string()),
        );
    }
    attrs
}

fn parse_nmap_port_line(line: &str, host: &str) -> Option<ParsedAsset> {
    // 80/tcp open http nginx 1.18.0
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 3 {
        return None;
    }
    let port_proto = parts[0];
    let state = parts[1];
    if !port_proto.contains('/') {
        return None;
    }
    if !matches!(state, "open" | "open|filtered" | "filtered") {
        return None;
    }
    let mut attrs = BTreeMap::<String, serde_json::Value>::new();
    attrs.insert("state".into(), serde_json::Value::String(state.to_string()));
    if let Some(service) = parts.get(2) {
        attrs.insert(
            "service".into(),
            serde_json::Value::String((*service).to_string()),
        );
    }
    if parts.len() > 3 {
        let version = parts[3..].join(" ");
        if !version.trim().is_empty() {
            attrs.insert("version".into(), serde_json::Value::String(version));
        }
    }
    if !host.trim().is_empty() {
        attrs.insert(
            "host".into(),
            serde_json::Value::String(host.trim().to_string()),
        );
    }
    Some(ParsedAsset {
        kind: "port".into(),
        key: port_proto.to_string(),
        attrs,
    })
}

fn ingest_json_value(value: &serde_json::Value, out: &mut ParseOutcome) {
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                ingest_json_value(item, out);
            }
        }
        serde_json::Value::Object(obj) => {
            // nuclei style
            if obj.get("template-id").is_some()
                || obj.get("templateID").is_some()
                || obj.get("matched-at").is_some()
                || obj.get("matched_at").is_some()
            {
                let title = obj
                    .get("template-id")
                    .or_else(|| obj.get("templateID"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("nuclei finding")
                    .to_string();
                let matched = obj
                    .get("matched-at")
                    .or_else(|| obj.get("matched_at"))
                    .or_else(|| obj.get("host"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let severity = obj
                    .get("info")
                    .and_then(|i| i.get("severity"))
                    .and_then(|v| v.as_str())
                    .or_else(|| obj.get("severity").and_then(|v| v.as_str()))
                    .unwrap_or("info")
                    .to_string();
                out.findings.push(ParsedFinding {
                    title,
                    detail: matched.clone(),
                    severity,
                    confidence: 0.9,
                    mitre: vec![],
                    category: "vuln".to_string(),
                    references: vec![],
                    evidence: matched.clone(),
                    asset_ref: matched.clone(),
                    attrs: BTreeMap::new(),
                });
                if !matched.is_empty() {
                    out.assets.push(ParsedAsset {
                        kind: if looks_like_url(&matched) {
                            "url".into()
                        } else {
                            "host".into()
                        },
                        key: matched,
                        attrs: BTreeMap::new(),
                    });
                }
                return;
            }

            // explicit asset
            if let (Some(kind), Some(key)) = (
                obj.get("kind").and_then(|v| v.as_str()),
                obj.get("key").and_then(|v| v.as_str()),
            ) {
                let mut attrs = BTreeMap::<String, serde_json::Value>::new();
                for (k, v) in obj.iter() {
                    if k != "kind" && k != "key" {
                        attrs.insert(k.clone(), v.clone());
                    }
                }
                out.assets.push(ParsedAsset {
                    kind: kind.to_string(),
                    key: key.to_string(),
                    attrs,
                });
                return;
            }

            // explicit finding
            if let Some(title) = obj
                .get("title")
                .and_then(|v| v.as_str())
                .or_else(|| obj.get("name").and_then(|v| v.as_str()))
            {
                if let Some(detail) = obj
                    .get("detail")
                    .and_then(|v| v.as_str())
                    .or_else(|| obj.get("description").and_then(|v| v.as_str()))
                    .or_else(|| obj.get("matched-at").and_then(|v| v.as_str()))
                {
                    out.findings.push(ParsedFinding {
                        title: title.to_string(),
                        detail: detail.to_string(),
                        severity: obj
                            .get("severity")
                            .and_then(|v| v.as_str())
                            .unwrap_or("info")
                            .to_string(),
                        confidence: obj
                            .get("confidence")
                            .and_then(|v| v.as_f64())
                            .unwrap_or(0.5) as f32,
                        mitre: obj
                            .get("mitre")
                            .and_then(|v| v.as_array())
                            .map(|a| {
                                a.iter()
                                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                                    .collect()
                            })
                            .unwrap_or_default(),
                        category: "vuln".to_string(),
                        references: vec![],
                        evidence: detail.to_string(),
                        asset_ref: detail.to_string(),
                        attrs: BTreeMap::new(),
                    });
                    return;
                }
            }

            // common url/host/ip fields
            let mut found = false;
            for (field, kind) in [
                ("url", "url"),
                ("matched-at", "url"),
                ("host", "host"),
                ("ip", "ip"),
                ("domain", "domain"),
                ("input", "url"),
            ] {
                if let Some(v) = obj.get(field).and_then(|v| v.as_str()) {
                    let v = v.trim();
                    if !v.is_empty() && (kind != "url" || looks_like_url(v) || looks_like_domain(v))
                    {
                        out.assets.push(ParsedAsset {
                            kind: kind.to_string(),
                            key: v.to_string(),
                            attrs: BTreeMap::new(),
                        });
                        found = true;
                    }
                }
            }
            if let Some(port) = obj.get("port") {
                let port_s = port
                    .as_i64()
                    .map(|n| n.to_string())
                    .or_else(|| port.as_str().map(|s| s.to_string()));
                if let Some(p) = port_s {
                    let host = obj
                        .get("host")
                        .or_else(|| obj.get("ip"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let key = if host.is_empty() {
                        p.clone()
                    } else {
                        format!("{}:{}", host, p)
                    };
                    let mut attrs = BTreeMap::<String, serde_json::Value>::new();
                    attrs.insert("port".into(), serde_json::Value::String(p));
                    out.assets.push(ParsedAsset {
                        kind: "service".into(),
                        key,
                        attrs,
                    });
                    found = true;
                }
            }
            if let Some(assets) = obj.get("assets").and_then(|v| v.as_array()) {
                for a in assets {
                    ingest_json_value(a, out);
                }
                found = true;
            }
            if let Some(findings) = obj.get("findings").and_then(|v| v.as_array()) {
                for f in findings {
                    ingest_json_value(f, out);
                }
                found = true;
            }
            if !found {
                out.unparsed_count += 1;
            }
        }
        _ => out.unparsed_count += 1,
    }
}

fn classify_line_asset(t: &str) -> Option<ParsedAsset> {
    if looks_like_url(t) {
        return Some(ParsedAsset {
            kind: "url".into(),
            key: t.to_string(),
            attrs: BTreeMap::new(),
        });
    }
    if looks_like_ip(t) {
        return Some(ParsedAsset {
            kind: "ip".into(),
            key: t.to_string(),
            attrs: BTreeMap::new(),
        });
    }
    if looks_like_host_port(t) {
        return Some(ParsedAsset {
            kind: "service".into(),
            key: t.to_string(),
            attrs: BTreeMap::new(),
        });
    }
    if looks_like_domain(t) {
        return Some(ParsedAsset {
            kind: "domain".into(),
            key: t.to_string(),
            attrs: BTreeMap::new(),
        });
    }
    if looks_like_email(t) {
        return Some(ParsedAsset {
            kind: "email".into(),
            key: t.to_string(),
            attrs: BTreeMap::new(),
        });
    }
    if looks_like_cve(t) {
        return Some(ParsedAsset {
            kind: "cve".into(),
            key: t.to_uppercase(),
            attrs: BTreeMap::new(),
        });
    }
    None
}

fn extract_url(t: &str) -> Option<String> {
    for token in t.split_whitespace() {
        let tok = token.trim_matches(|c: char| "\"'()[]<>,;".contains(c));
        if looks_like_url(tok) {
            return Some(tok.to_string());
        }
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
            while start > 0
                && (bytes[start - 1].is_ascii_alphanumeric()
                    || bytes[start - 1] == b'_'
                    || bytes[start - 1] == b'-')
            {
                start -= 1;
            }
            let mut end = i + 1;
            while end < bytes.len() && bytes[end] != b'}' && end - i < 140 {
                end += 1;
            }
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

fn looks_like_url(s: &str) -> bool {
    s.starts_with("http://") || s.starts_with("https://")
}
fn looks_like_ip(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok())
}
fn looks_like_domain(s: &str) -> bool {
    if !s.contains('.') || s.contains(' ') || s.contains('/') || s.contains(':') || s.contains('@')
    {
        return false;
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() < 2 {
        return false;
    }
    parts
        .iter()
        .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        && parts
            .last()
            .map(|t| t.len() >= 2 && t.chars().all(|c| c.is_ascii_alphabetic()))
            .unwrap_or(false)
}
fn looks_like_host_port(s: &str) -> bool {
    if let Some((host, port)) = s.rsplit_once(':') {
        if !port.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        return looks_like_ip(host) || looks_like_domain(host) || host == "localhost";
    }
    false
}
fn looks_like_email(s: &str) -> bool {
    if s.contains(' ') || !s.contains('@') || !s.contains('.') {
        return false;
    }
    let mut parts = s.split('@');
    let a = parts.next().unwrap_or("");
    let b = parts.next().unwrap_or("");
    !a.is_empty() && looks_like_domain(b) && parts.next().is_none()
}
fn looks_like_cve(s: &str) -> bool {
    let u = s.to_uppercase();
    u.starts_with("CVE-") && u.len() >= 10
}

// ============================================================================
// Tool-Specific Parsers
// ============================================================================

fn parse_httpx_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
            ingest_httpx(&v, &mut out);
        } else {
            out.unparsed_count += 1;
        }
    }
    out
}

fn ingest_httpx(v: &serde_json::Value, out: &mut ParseOutcome) {
    // httpx JSON output: {"url":"http://example.com","status_code":200,"title":"Example","webserver":"nginx","tech":["nginx","php"],"a":["1.2.3.4"],"cdn":["cloudflare"]}
    let mut attrs = BTreeMap::<String, serde_json::Value>::new();
    if let Some(url) = v.get("url").and_then(|x| x.as_str()) {
        out.assets.push(ParsedAsset {
            kind: "url".into(),
            key: url.to_string(),
            attrs: BTreeMap::new(),
        });
        if let Some(sc) = v.get("status_code").and_then(|x| x.as_i64()) {
            attrs.insert("status_code".into(), serde_json::Value::Number(sc.into()));
        }
        if let Some(title) = v.get("title").and_then(|x| x.as_str()) {
            attrs.insert("title".into(), serde_json::Value::String(title.to_string()));
        }
        if let Some(ws) = v.get("webserver").and_then(|x| x.as_str()) {
            attrs.insert(
                "webserver".into(),
                serde_json::Value::String(ws.to_string()),
            );
            out.assets.push(ParsedAsset {
                kind: "tech".into(),
                key: ws.to_string(),
                attrs: BTreeMap::new(),
            });
        }
        if let Some(tech) = v.get("tech").and_then(|x| x.as_array()) {
            for t in tech {
                if let Some(s) = t.as_str() {
                    out.assets.push(ParsedAsset {
                        kind: "tech".into(),
                        key: s.to_string(),
                        attrs: BTreeMap::new(),
                    });
                }
            }
        }
        if let Some(cdn) = v.get("cdn").and_then(|x| x.as_array()) {
            for c in cdn {
                if let Some(s) = c.as_str() {
                    out.assets.push(ParsedAsset {
                        kind: "cdn".into(),
                        key: s.to_string(),
                        attrs: BTreeMap::new(),
                    });
                }
            }
        }
        if let Some(a) = v.get("a").and_then(|x| x.as_array()) {
            for ip in a {
                if let Some(s) = ip.as_str() {
                    out.assets.push(ParsedAsset {
                        kind: "ip".into(),
                        key: s.to_string(),
                        attrs: BTreeMap::new(),
                    });
                }
            }
        }
    }
}

fn parse_naabu_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
            if let (Some(ip), Some(port)) = (
                v.get("ip").and_then(|x| x.as_str()),
                v.get("port").and_then(|x| x.as_i64()),
            ) {
                let key = format!("{}:{}", ip, port);
                let mut attrs = BTreeMap::<String, serde_json::Value>::new();
                attrs.insert("ip".into(), serde_json::Value::String(ip.to_string()));
                attrs.insert("port".into(), serde_json::Value::Number(port.into()));
                if let Some(proto) = v.get("protocol").and_then(|x| x.as_str()) {
                    attrs.insert(
                        "protocol".into(),
                        serde_json::Value::String(proto.to_string()),
                    );
                }
                out.assets.push(ParsedAsset {
                    kind: "service".into(),
                    key,
                    attrs,
                });
            } else if let Some(host) = v.get("host").and_then(|x| x.as_str()) {
                if let Some(port) = v.get("port").and_then(|x| x.as_i64()) {
                    let key = format!("{}:{}", host, port);
                    let mut attrs = BTreeMap::<String, serde_json::Value>::new();
                    attrs.insert("host".into(), serde_json::Value::String(host.to_string()));
                    attrs.insert("port".into(), serde_json::Value::Number(port.into()));
                    out.assets.push(ParsedAsset {
                        kind: "service".into(),
                        key,
                        attrs,
                    });
                }
            }
        } else {
            out.unparsed_count += 1;
        }
    }
    out
}

fn parse_nuclei_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
            ingest_nuclei(&v, &mut out);
        } else {
            out.unparsed_count += 1;
        }
    }
    out
}

fn ingest_nuclei(v: &serde_json::Value, out: &mut ParseOutcome) {
    // nuclei JSON output
    let title = v
        .get("template-id")
        .or_else(|| v.get("templateID"))
        .and_then(|x| x.as_str())
        .unwrap_or("nuclei finding")
        .to_string();
    let matched = v
        .get("matched-at")
        .or_else(|| v.get("matched_at"))
        .or_else(|| v.get("host"))
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let severity = v
        .get("info")
        .and_then(|i| i.get("severity"))
        .and_then(|x| x.as_str())
        .or_else(|| v.get("severity").and_then(|x| x.as_str()))
        .unwrap_or("info")
        .to_string();
    let mut mitre = Vec::new();
    if let Some(m) = v
        .get("info")
        .and_then(|i| i.get("mitre"))
        .and_then(|x| x.as_array())
    {
        mitre = m
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .collect();
    }
    let description = v
        .get("info")
        .and_then(|i| i.get("description"))
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let reference = v
        .get("info")
        .and_then(|i| i.get("reference"))
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    out.findings.push(ParsedFinding {
        title,
        detail: matched.clone(),
        severity,
        confidence: 0.9,
        mitre,
        category: "vuln".to_string(),
        references: reference,
        evidence: description,
        asset_ref: matched.clone(),
        attrs: BTreeMap::new(),
    });

    if !matched.is_empty() {
        out.assets.push(ParsedAsset {
            kind: if looks_like_url(&matched) {
                "url".into()
            } else {
                "host".into()
            },
            key: matched,
            attrs: BTreeMap::new(),
        });
    }
}

fn parse_subfinder_jsonl(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
            if let Some(host) = v.get("host").and_then(|x| x.as_str()) {
                out.assets.push(ParsedAsset {
                    kind: "subdomain".into(),
                    key: host.to_string(),
                    attrs: BTreeMap::from([(
                        "source".into(),
                        serde_json::Value::String("subfinder".into()),
                    )]),
                });
            }
        } else if looks_like_domain(t) {
            out.assets.push(ParsedAsset {
                kind: "subdomain".into(),
                key: t.to_string(),
                attrs: BTreeMap::from([(
                    "source".into(),
                    serde_json::Value::String("subfinder".into()),
                )]),
            });
        } else {
            out.unparsed_count += 1;
        }
    }
    out
}

fn parse_amass_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    // amass JSON output is typically an array of objects
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(trimmed) {
            for v in arr {
                ingest_amass(&v, &mut out);
            }
            return out;
        }
    }
    // Fallback to JSONL
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
            ingest_amass(&v, &mut out);
        } else {
            out.unparsed_count += 1;
        }
    }
    out
}

fn ingest_amass(v: &serde_json::Value, out: &mut ParseOutcome) {
    if let Some(name) = v.get("name").and_then(|x| x.as_str()) {
        out.assets.push(ParsedAsset {
            kind: "subdomain".into(),
            key: name.to_string(),
            attrs: BTreeMap::from([("source".into(), serde_json::Value::String("amass".into()))]),
        });
    }
    if let Some(addr) = v.get("addresses").and_then(|x| x.as_array()) {
        for a in addr {
            if let Some(ip) = a.get("ip").and_then(|x| x.as_str()) {
                out.assets.push(ParsedAsset {
                    kind: "ip".into(),
                    key: ip.to_string(),
                    attrs: BTreeMap::new(),
                });
            }
        }
    }
}

fn parse_dnsx_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
            if let Some(host) = v.get("host").and_then(|x| x.as_str()) {
                out.assets.push(ParsedAsset {
                    kind: "domain".into(),
                    key: host.to_string(),
                    attrs: BTreeMap::new(),
                });
            }
            if let Some(a) = v.get("a").and_then(|x| x.as_array()) {
                for ip in a {
                    if let Some(s) = ip.as_str() {
                        out.assets.push(ParsedAsset {
                            kind: "ip".into(),
                            key: s.to_string(),
                            attrs: BTreeMap::new(),
                        });
                    }
                }
            }
            if let Some(cname) = v.get("cname").and_then(|x| x.as_str()) {
                out.assets.push(ParsedAsset {
                    kind: "cname".into(),
                    key: cname.to_string(),
                    attrs: BTreeMap::new(),
                });
            }
            if let Some(ns) = v.get("ns").and_then(|x| x.as_array()) {
                for n in ns {
                    if let Some(s) = n.as_str() {
                        out.assets.push(ParsedAsset {
                            kind: "ns_record".into(),
                            key: s.to_string(),
                            attrs: BTreeMap::new(),
                        });
                    }
                }
            }
            if let Some(mx) = v.get("mx").and_then(|x| x.as_array()) {
                for m in mx {
                    if let Some(s) = m.as_str() {
                        out.assets.push(ParsedAsset {
                            kind: "mx_record".into(),
                            key: s.to_string(),
                            attrs: BTreeMap::new(),
                        });
                    }
                }
            }
            if let Some(txt) = v.get("txt").and_then(|x| x.as_array()) {
                for t in txt {
                    if let Some(s) = t.as_str() {
                        out.assets.push(ParsedAsset {
                            kind: "txt_record".into(),
                            key: s.to_string(),
                            attrs: BTreeMap::new(),
                        });
                    }
                }
            }
        } else {
            out.unparsed_count += 1;
        }
    }
    out
}

fn parse_findomain_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    // findomain JSON output: array of subdomains
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        if let Ok(arr) = serde_json::from_str::<Vec<String>>(trimmed) {
            for host in arr {
                out.assets.push(ParsedAsset {
                    kind: "subdomain".into(),
                    key: host,
                    attrs: BTreeMap::from([(
                        "source".into(),
                        serde_json::Value::String("findomain".into()),
                    )]),
                });
            }
            return out;
        }
    }
    // Fallback to JSONL
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
            if let Some(host) = v.get("host").and_then(|x| x.as_str()) {
                out.assets.push(ParsedAsset {
                    kind: "subdomain".into(),
                    key: host.to_string(),
                    attrs: BTreeMap::from([(
                        "source".into(),
                        serde_json::Value::String("findomain".into()),
                    )]),
                });
            }
        } else if looks_like_domain(t) {
            out.assets.push(ParsedAsset {
                kind: "subdomain".into(),
                key: t.to_string(),
                attrs: BTreeMap::from([(
                    "source".into(),
                    serde_json::Value::String("findomain".into()),
                )]),
            });
        } else {
            out.unparsed_count += 1;
        }
    }
    out
}

fn parse_assetfinder_lines(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if looks_like_domain(t) {
            out.assets.push(ParsedAsset {
                kind: "subdomain".into(),
                key: t.to_string(),
                attrs: BTreeMap::from([(
                    "source".into(),
                    serde_json::Value::String("assetfinder".into()),
                )]),
            });
        } else {
            out.unparsed_count += 1;
        }
    }
    out
}

fn parse_shuffledns_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
            if let Some(host) = v.get("host").and_then(|x| x.as_str()) {
                out.assets.push(ParsedAsset {
                    kind: "subdomain".into(),
                    key: host.to_string(),
                    attrs: BTreeMap::from([(
                        "source".into(),
                        serde_json::Value::String("shuffledns".into()),
                    )]),
                });
            }
        } else if looks_like_domain(t) {
            out.assets.push(ParsedAsset {
                kind: "subdomain".into(),
                key: t.to_string(),
                attrs: BTreeMap::from([(
                    "source".into(),
                    serde_json::Value::String("shuffledns".into()),
                )]),
            });
        } else {
            out.unparsed_count += 1;
        }
    }
    out
}

fn parse_puredns_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
            if let Some(host) = v.get("host").and_then(|x| x.as_str()) {
                out.assets.push(ParsedAsset {
                    kind: "subdomain".into(),
                    key: host.to_string(),
                    attrs: BTreeMap::from([(
                        "source".into(),
                        serde_json::Value::String("puredns".into()),
                    )]),
                });
            }
        } else if looks_like_domain(t) {
            out.assets.push(ParsedAsset {
                kind: "subdomain".into(),
                key: t.to_string(),
                attrs: BTreeMap::from([(
                    "source".into(),
                    serde_json::Value::String("puredns".into()),
                )]),
            });
        } else {
            out.unparsed_count += 1;
        }
    }
    out
}

fn parse_gobuster_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    // gobuster JSON output
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Some(results) = v.get("results").and_then(|x| x.as_array()) {
            for r in results {
                if let Some(found) = r.get("found").and_then(|x| x.as_str()) {
                    if looks_like_domain(found) {
                        out.assets.push(ParsedAsset {
                            kind: "subdomain".into(),
                            key: found.to_string(),
                            attrs: BTreeMap::from([(
                                "source".into(),
                                serde_json::Value::String("gobuster".into()),
                            )]),
                        });
                    } else if looks_like_url(found) {
                        out.assets.push(ParsedAsset {
                            kind: "url".into(),
                            key: found.to_string(),
                            attrs: BTreeMap::from([(
                                "source".into(),
                                serde_json::Value::String("gobuster".into()),
                            )]),
                        });
                    }
                }
            }
        }
    }
    // Also try JSONL
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
            if let Some(found) = v.get("found").and_then(|x| x.as_str()) {
                if looks_like_domain(found) {
                    out.assets.push(ParsedAsset {
                        kind: "subdomain".into(),
                        key: found.to_string(),
                        attrs: BTreeMap::from([(
                            "source".into(),
                            serde_json::Value::String("gobuster".into()),
                        )]),
                    });
                }
            }
        }
    }
    out
}

fn parse_masscan_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    // masscan JSON output
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Some(results) = v.get("results").and_then(|x| x.as_array()) {
            for r in results {
                if let (Some(ip), Some(ports)) = (
                    r.get("ip").and_then(|x| x.as_str()),
                    r.get("ports").and_then(|x| x.as_array()),
                ) {
                    for p in ports {
                        if let Some(port) = p.get("port").and_then(|x| x.as_i64()) {
                            let proto = p.get("proto").and_then(|x| x.as_str()).unwrap_or("tcp");
                            let key = format!("{}:{}/{}", ip, port, proto);
                            let mut attrs = BTreeMap::<String, serde_json::Value>::new();
                            attrs.insert("ip".into(), serde_json::Value::String(ip.to_string()));
                            attrs.insert("port".into(), serde_json::Value::Number(port.into()));
                            attrs.insert(
                                "protocol".into(),
                                serde_json::Value::String(proto.to_string()),
                            );
                            out.assets.push(ParsedAsset {
                                kind: "service".into(),
                                key,
                                attrs,
                            });
                        }
                    }
                }
            }
        }
    }
    out
}

fn parse_nmap_xml(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    // Simple XML parsing for nmap - look for host/port elements
    for line in raw.lines() {
        let t = line.trim();
        if t.contains("<host>") || t.contains("<address") || t.contains("<port") {
            // Extract IP
            if let Some(addr_start) = t.find("addr=\"") {
                let addr_start = addr_start + 6;
                if let Some(addr_end) = t[addr_start..].find('"') {
                    let ip = &t[addr_start..addr_start + addr_end];
                    if looks_like_ip(ip) {
                        out.assets.push(ParsedAsset {
                            kind: "host".into(),
                            key: ip.to_string(),
                            attrs: BTreeMap::new(),
                        });
                    }
                }
            }
            // Extract port
            if let Some(port_start) = t.find("portid=\"") {
                let port_start = port_start + 8;
                if let Some(port_end) = t[port_start..].find('"') {
                    let port = &t[port_start..port_start + port_end];
                    if let Some(proto_start) = t.find("protocol=\"") {
                        let proto_start = proto_start + 10;
                        if let Some(proto_end) = t[proto_start..].find('"') {
                            let proto = &t[proto_start..proto_start + proto_end];
                            let key = format!("{}:{}/{}", "", port, proto); // host would need context
                            let mut attrs = BTreeMap::<String, serde_json::Value>::new();
                            attrs
                                .insert("port".into(), serde_json::Value::String(port.to_string()));
                            attrs.insert(
                                "protocol".into(),
                                serde_json::Value::String(proto.to_string()),
                            );
                            out.assets.push(ParsedAsset {
                                kind: "service".into(),
                                key,
                                attrs,
                            });
                        }
                    }
                }
            }
        }
    }
    out
}

fn parse_whatweb_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    // whatweb JSON output: array of objects with plugins
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(trimmed) {
            for v in arr {
                if let Some(target) = v.get("target").and_then(|x| x.as_str()) {
                    out.assets.push(ParsedAsset {
                        kind: "url".into(),
                        key: target.to_string(),
                        attrs: BTreeMap::new(),
                    });
                }
                if let Some(plugins) = v.get("plugins").and_then(|x| x.as_object()) {
                    for (name, info) in plugins {
                        let version = info.get("version").and_then(|x| x.as_str()).unwrap_or("");
                        let key = if version.is_empty() {
                            name.clone()
                        } else {
                            format!("{} {}", name, version)
                        };
                        out.assets.push(ParsedAsset {
                            kind: "tech".into(),
                            key,
                            attrs: BTreeMap::from([(
                                "source".into(),
                                serde_json::Value::String("whatweb".into()),
                            )]),
                        });
                    }
                }
            }
        }
    }
    out
}

fn parse_webanalyze_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    // webanalyze JSON output
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Some(matches) = v.get("matches").and_then(|x| x.as_array()) {
            for m in matches {
                if let Some(name) = m.get("name").and_then(|x| x.as_str()) {
                    let version = m.get("version").and_then(|x| x.as_str()).unwrap_or("");
                    let key = if version.is_empty() {
                        name.to_string()
                    } else {
                        format!("{} {}", name, version)
                    };
                    out.assets.push(ParsedAsset {
                        kind: "tech".into(),
                        key,
                        attrs: BTreeMap::from([(
                            "source".into(),
                            serde_json::Value::String("webanalyze".into()),
                        )]),
                    });
                }
            }
        }
    }
    out
}

fn parse_wafw00f_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    // wafw00f JSON output
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Some(waf) = v.get("waf").and_then(|x| x.as_str()) {
            if waf != "None" && !waf.is_empty() {
                out.assets.push(ParsedAsset {
                    kind: "waf".into(),
                    key: waf.to_string(),
                    attrs: BTreeMap::from([(
                        "source".into(),
                        serde_json::Value::String("wafw00f".into()),
                    )]),
                });
            }
        }
        if let Some(url) = v.get("url").and_then(|x| x.as_str()) {
            out.assets.push(ParsedAsset {
                kind: "url".into(),
                key: url.to_string(),
                attrs: BTreeMap::new(),
            });
        }
    }
    out
}

fn parse_tlsx_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
            if let Some(san) = v.get("san").and_then(|x| x.as_array()) {
                for s in san {
                    if let Some(d) = s.as_str() {
                        out.assets.push(ParsedAsset {
                            kind: "san".into(),
                            key: d.to_string(),
                            attrs: BTreeMap::new(),
                        });
                    }
                }
            }
            if let Some(host) = v.get("host").and_then(|x| x.as_str()) {
                out.assets.push(ParsedAsset {
                    kind: "domain".into(),
                    key: host.to_string(),
                    attrs: BTreeMap::new(),
                });
            }
            if let Some(port) = v.get("port").and_then(|x| x.as_i64()) {
                if let Some(ip) = v.get("ip").and_then(|x| x.as_str()) {
                    let key = format!("{}:{}", ip, port);
                    let mut attrs = BTreeMap::<String, serde_json::Value>::new();
                    attrs.insert("port".into(), serde_json::Value::Number(port.into()));
                    out.assets.push(ParsedAsset {
                        kind: "service".into(),
                        key,
                        attrs,
                    });
                }
            }
        } else {
            out.unparsed_count += 1;
        }
    }
    out
}

fn parse_openssl_lines(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    for line in raw.lines() {
        let t = line.trim();
        if t.starts_with("subject=") || t.starts_with("issuer=") {
            out.assets.push(ParsedAsset {
                kind: "cert".into(),
                key: t.to_string(),
                attrs: BTreeMap::new(),
            });
        }
    }
    out
}

fn parse_theharvester_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Some(emails) = v.get("emails").and_then(|x| x.as_array()) {
            for e in emails {
                if let Some(s) = e.as_str() {
                    out.assets.push(ParsedAsset {
                        kind: "email".into(),
                        key: s.to_string(),
                        attrs: BTreeMap::from([(
                            "source".into(),
                            serde_json::Value::String("theharvester".into()),
                        )]),
                    });
                }
            }
        }
        if let Some(hosts) = v.get("hosts").and_then(|x| x.as_array()) {
            for h in hosts {
                if let Some(s) = h.as_str() {
                    out.assets.push(ParsedAsset {
                        kind: "subdomain".into(),
                        key: s.to_string(),
                        attrs: BTreeMap::from([(
                            "source".into(),
                            serde_json::Value::String("theharvester".into()),
                        )]),
                    });
                }
            }
        }
    }
    out
}

fn parse_sherlock_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        for (site, info) in v.as_object().unwrap_or(&serde_json::Map::new()) {
            if let Some(exists) = info.get("exists").and_then(|x| x.as_bool()) {
                if exists {
                    if let Some(url) = info.get("url").and_then(|x| x.as_str()) {
                        out.assets.push(ParsedAsset {
                            kind: "url".into(),
                            key: url.to_string(),
                            attrs: BTreeMap::from([(
                                "source".into(),
                                serde_json::Value::String(site.into()),
                            )]),
                        });
                    }
                }
            }
        }
    }
    out
}

fn parse_katana_jsonl(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
            if let Some(url) = v.get("url").and_then(|x| x.as_str()) {
                out.assets.push(ParsedAsset {
                    kind: "url".into(),
                    key: url.to_string(),
                    attrs: BTreeMap::from([(
                        "source".into(),
                        serde_json::Value::String("katana".into()),
                    )]),
                });
            }
        } else if looks_like_url(t) {
            out.assets.push(ParsedAsset {
                kind: "url".into(),
                key: t.to_string(),
                attrs: BTreeMap::from([(
                    "source".into(),
                    serde_json::Value::String("katana".into()),
                )]),
            });
        } else {
            out.unparsed_count += 1;
        }
    }
    out
}

fn parse_gospider_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    // gospider JSON output
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Some(output) = v.get("output").and_then(|x| x.as_str()) {
            for line in output.lines() {
                if looks_like_url(line.trim()) {
                    out.assets.push(ParsedAsset {
                        kind: "url".into(),
                        key: line.trim().to_string(),
                        attrs: BTreeMap::from([(
                            "source".into(),
                            serde_json::Value::String("gospider".into()),
                        )]),
                    });
                }
            }
        }
    }
    out
}

fn parse_waybackurls_lines(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if looks_like_url(t) {
            out.assets.push(ParsedAsset {
                kind: "url".into(),
                key: t.to_string(),
                attrs: BTreeMap::from([(
                    "source".into(),
                    serde_json::Value::String("waybackurls".into()),
                )]),
            });
        } else {
            out.unparsed_count += 1;
        }
    }
    out
}

fn parse_gau_jsonl(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
            if let Some(url) = v.get("url").and_then(|x| x.as_str()) {
                out.assets.push(ParsedAsset {
                    kind: "url".into(),
                    key: url.to_string(),
                    attrs: BTreeMap::from([(
                        "source".into(),
                        serde_json::Value::String("gau".into()),
                    )]),
                });
            }
        } else if looks_like_url(t) {
            out.assets.push(ParsedAsset {
                kind: "url".into(),
                key: t.to_string(),
                attrs: BTreeMap::from([("source".into(), serde_json::Value::String("gau".into()))]),
            });
        } else {
            out.unparsed_count += 1;
        }
    }
    out
}

fn parse_exiftool_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    // exiftool JSON output: array of objects
    if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(raw) {
        for v in arr {
            for (k, val) in v.as_object().unwrap_or(&serde_json::Map::new()) {
                if let Some(s) = val.as_str() {
                    if looks_like_email(s) {
                        out.assets.push(ParsedAsset {
                            kind: "email".into(),
                            key: s.to_string(),
                            attrs: BTreeMap::from([
                                (
                                    "source".into(),
                                    serde_json::Value::String("exiftool".into()),
                                ),
                                ("field".into(), serde_json::Value::String(k.into())),
                            ]),
                        });
                    } else if looks_like_url(s) {
                        out.assets.push(ParsedAsset {
                            kind: "url".into(),
                            key: s.to_string(),
                            attrs: BTreeMap::from([
                                (
                                    "source".into(),
                                    serde_json::Value::String("exiftool".into()),
                                ),
                                ("field".into(), serde_json::Value::String(k.into())),
                            ]),
                        });
                    }
                }
            }
        }
    }
    out
}

fn parse_gitleaks_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    // gitleaks JSON output: array of findings
    if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(raw) {
        for v in arr {
            if let (Some(rule), Some(secret), Some(file)) = (
                v.get("RuleID").and_then(|x| x.as_str()),
                v.get("Secret").and_then(|x| x.as_str()),
                v.get("File").and_then(|x| x.as_str()),
            ) {
                out.findings.push(ParsedFinding {
                    title: format!("Secret: {}", rule),
                    detail: format!("File: {}", file),
                    severity: "high".to_string(),
                    confidence: 0.95,
                    mitre: vec!["T1552".to_string()],
                    category: "credential_leak".to_string(),
                    references: vec![],
                    evidence: secret.chars().take(50).collect(),
                    asset_ref: file.to_string(),
                    attrs: BTreeMap::from([
                        ("rule".into(), serde_json::Value::String(rule.into())),
                        ("file".into(), serde_json::Value::String(file.into())),
                    ]),
                });
            }
        }
    }
    out
}

fn parse_trufflehog_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
            if let (Some(detector), Some(raw_secret), Some(path)) = (
                v.get("detector_type").and_then(|x| x.as_str()),
                v.get("raw").and_then(|x| x.as_str()),
                v.get("path").and_then(|x| x.as_str()),
            ) {
                out.findings.push(ParsedFinding {
                    title: format!("Secret: {}", detector),
                    detail: format!("File: {}", path),
                    severity: "high".to_string(),
                    confidence: 0.9,
                    mitre: vec!["T1552".to_string()],
                    category: "credential_leak".to_string(),
                    references: vec![],
                    evidence: raw_secret.chars().take(50).collect(),
                    asset_ref: path.to_string(),
                    attrs: BTreeMap::from([
                        (
                            "detector".into(),
                            serde_json::Value::String(detector.into()),
                        ),
                        ("file".into(), serde_json::Value::String(path.into())),
                    ]),
                });
            }
        } else {
            out.unparsed_count += 1;
        }
    }
    out
}

fn parse_subzy_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    // subzy JSON output
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Some(results) = v.get("results").and_then(|x| x.as_array()) {
            for r in results {
                if let (Some(subdomain), Some(takeover)) = (
                    r.get("subdomain").and_then(|x| x.as_str()),
                    r.get("takeover").and_then(|x| x.as_bool()),
                ) {
                    if takeover {
                        out.findings.push(ParsedFinding {
                            title: "Subdomain Takeover".to_string(),
                            detail: format!("{} is vulnerable to takeover", subdomain),
                            severity: "high".to_string(),
                            confidence: 0.95,
                            mitre: vec!["T1583.001".to_string()],
                            category: "takeover".to_string(),
                            references: vec![],
                            evidence: subdomain.to_string(),
                            asset_ref: subdomain.to_string(),
                            attrs: BTreeMap::from([(
                                "subdomain".into(),
                                serde_json::Value::String(subdomain.into()),
                            )]),
                        });
                    }
                }
            }
        }
    }
    out
}

fn parse_gowitness_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    // gowitness JSON output
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Some(url) = v.get("url").and_then(|x| x.as_str()) {
            out.assets.push(ParsedAsset {
                kind: "url".into(),
                key: url.to_string(),
                attrs: BTreeMap::new(),
            });
        }
        if let Some(screenshot) = v.get("screenshot_path").and_then(|x| x.as_str()) {
            out.assets.push(ParsedAsset {
                kind: "screenshot".into(),
                key: screenshot.to_string(),
                attrs: BTreeMap::new(),
            });
        }
    }
    out
}

fn parse_ffuf_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    // ffuf JSON output
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Some(results) = v.get("results").and_then(|x| x.as_array()) {
            for r in results {
                if let Some(url) = r.get("url").and_then(|x| x.as_str()) {
                    out.assets.push(ParsedAsset {
                        kind: "url".into(),
                        key: url.to_string(),
                        attrs: BTreeMap::from([(
                            "source".into(),
                            serde_json::Value::String("ffuf".into()),
                        )]),
                    });
                    if let Some(status) = r.get("status").and_then(|x| x.as_i64()) {
                        out.assets
                            .last_mut()
                            .unwrap()
                            .attrs
                            .insert("status".into(), serde_json::Value::Number(status.into()));
                    }
                }
            }
        }
    }
    out
}

fn parse_arjun_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    // arjun JSON output: {"params": ["param1", "param2"], "url": "..."}
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Some(url) = v.get("url").and_then(|x| x.as_str()) {
            out.assets.push(ParsedAsset {
                kind: "url".into(),
                key: url.to_string(),
                attrs: BTreeMap::new(),
            });
        }
        if let Some(params) = v.get("params").and_then(|x| x.as_array()) {
            for p in params {
                if let Some(s) = p.as_str() {
                    out.assets.push(ParsedAsset {
                        kind: "parameter".into(),
                        key: s.to_string(),
                        attrs: BTreeMap::from([(
                            "source".into(),
                            serde_json::Value::String("arjun".into()),
                        )]),
                    });
                }
            }
        }
    }
    out
}

fn parse_crtndstry_lines(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if looks_like_domain(t) {
            out.assets.push(ParsedAsset {
                kind: "subdomain".into(),
                key: t.to_string(),
                attrs: BTreeMap::from([(
                    "source".into(),
                    serde_json::Value::String("crtndstry".into()),
                )]),
            });
        } else {
            out.unparsed_count += 1;
        }
    }
    out
}

fn parse_sublist3r_lines(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if looks_like_domain(t) {
            out.assets.push(ParsedAsset {
                kind: "subdomain".into(),
                key: t.to_string(),
                attrs: BTreeMap::from([(
                    "source".into(),
                    serde_json::Value::String("sublist3r".into()),
                )]),
            });
        } else {
            out.unparsed_count += 1;
        }
    }
    out
}

fn parse_dig_lines(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with(';') {
            continue;
        }
        // dig output: example.com. 300 IN A 1.2.3.4
        let parts: Vec<&str> = t.split_whitespace().collect();
        if parts.len() >= 5 {
            let name = parts[0].trim_end_matches('.');
            let rectype = parts[3];
            let value = parts[4];
            match rectype {
                "A" | "AAAA" => out.assets.push(ParsedAsset {
                    kind: "ip".into(),
                    key: value.to_string(),
                    attrs: BTreeMap::from([
                        ("domain".into(), serde_json::Value::String(name.into())),
                        ("type".into(), serde_json::Value::String(rectype.into())),
                    ]),
                }),
                "CNAME" => out.assets.push(ParsedAsset {
                    kind: "cname".into(),
                    key: value.trim_end_matches('.').to_string(),
                    attrs: BTreeMap::from([(
                        "domain".into(),
                        serde_json::Value::String(name.into()),
                    )]),
                }),
                "MX" => out.assets.push(ParsedAsset {
                    kind: "mx_record".into(),
                    key: value.to_string(),
                    attrs: BTreeMap::from([(
                        "domain".into(),
                        serde_json::Value::String(name.into()),
                    )]),
                }),
                "NS" => out.assets.push(ParsedAsset {
                    kind: "ns_record".into(),
                    key: value.trim_end_matches('.').to_string(),
                    attrs: BTreeMap::from([(
                        "domain".into(),
                        serde_json::Value::String(name.into()),
                    )]),
                }),
                "TXT" => out.assets.push(ParsedAsset {
                    kind: "txt_record".into(),
                    key: value.to_string(),
                    attrs: BTreeMap::from([(
                        "domain".into(),
                        serde_json::Value::String(name.into()),
                    )]),
                }),
                "SOA" => out.assets.push(ParsedAsset {
                    kind: "soa_record".into(),
                    key: value.to_string(),
                    attrs: BTreeMap::from([(
                        "domain".into(),
                        serde_json::Value::String(name.into()),
                    )]),
                }),
                _ => out.unparsed_count += 1,
            }
        } else {
            out.unparsed_count += 1;
        }
    }
    out
}

fn parse_whois_lines(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let lower = t.to_lowercase();
        if lower.starts_with("domain name:")
            || lower.starts_with("registrar:")
            || lower.starts_with("creation date:")
            || lower.starts_with("expiry date:")
            || lower.starts_with("name server:")
        {
            out.assets.push(ParsedAsset {
                kind: "whois".into(),
                key: t.to_string(),
                attrs: BTreeMap::new(),
            });
        }
    }
    out
}

fn parse_dnsrecon_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Some(records) = v.get("records").and_then(|x| x.as_array()) {
            for r in records {
                if let Some(name) = r.get("name").and_then(|x| x.as_str()) {
                    if let Some(record_type) = r.get("type").and_then(|x| x.as_str()) {
                        let value = r.get("value").and_then(|x| x.as_str()).unwrap_or("");
                        let kind = match record_type {
                            "A" | "AAAA" => "ip",
                            "CNAME" => "cname",
                            "MX" => "mx_record",
                            "NS" => "ns_record",
                            "TXT" => "txt_record",
                            "SOA" => "soa_record",
                            _ => "dns_record",
                        };
                        out.assets.push(ParsedAsset {
                            kind: kind.into(),
                            key: value.to_string(),
                            attrs: BTreeMap::from([
                                ("name".into(), serde_json::Value::String(name.into())),
                                ("type".into(), serde_json::Value::String(record_type.into())),
                                (
                                    "source".into(),
                                    serde_json::Value::String("dnsrecon".into()),
                                ),
                            ]),
                        });
                    }
                }
            }
        }
    }
    out
}

fn parse_asnmap_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
            if let (Some(asn), Some(prefix)) = (
                v.get("asn").and_then(|x| x.as_str()),
                v.get("prefix").and_then(|x| x.as_str()),
            ) {
                out.assets.push(ParsedAsset {
                    kind: "asn".into(),
                    key: format!("{} {}", asn, prefix),
                    attrs: BTreeMap::from([
                        ("asn".into(), serde_json::Value::String(asn.into())),
                        ("prefix".into(), serde_json::Value::String(prefix.into())),
                        ("source".into(), serde_json::Value::String("asnmap".into())),
                    ]),
                });
            }
        } else {
            // asnmap line format: AS12345 1.2.3.0/24
            let parts: Vec<&str> = t.split_whitespace().collect();
            if parts.len() >= 2 && parts[0].starts_with("AS") {
                out.assets.push(ParsedAsset {
                    kind: "asn".into(),
                    key: format!("{} {}", parts[0], parts[1]),
                    attrs: BTreeMap::from([
                        ("asn".into(), serde_json::Value::String(parts[0].into())),
                        ("prefix".into(), serde_json::Value::String(parts[1].into())),
                        ("source".into(), serde_json::Value::String("asnmap".into())),
                    ]),
                });
            } else {
                out.unparsed_count += 1;
            }
        }
    }
    out
}

fn parse_awscli_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    // aws s3api list-buckets, aws ec2 describe-instances, etc.
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Some(buckets) = v.get("Buckets").and_then(|x| x.as_array()) {
            for b in buckets {
                if let Some(name) = b.get("Name").and_then(|x| x.as_str()) {
                    out.assets.push(ParsedAsset {
                        kind: "bucket".into(),
                        key: name.to_string(),
                        attrs: BTreeMap::from([(
                            "source".into(),
                            serde_json::Value::String("awscli".into()),
                        )]),
                    });
                }
            }
        }
        if let Some(reservations) = v.get("Reservations").and_then(|x| x.as_array()) {
            for r in reservations {
                if let Some(instances) = r.get("Instances").and_then(|x| x.as_array()) {
                    for i in instances {
                        if let Some(id) = i.get("InstanceId").and_then(|x| x.as_str()) {
                            out.assets.push(ParsedAsset {
                                kind: "instance".into(),
                                key: id.to_string(),
                                attrs: BTreeMap::from([(
                                    "source".into(),
                                    serde_json::Value::String("awscli".into()),
                                )]),
                            });
                        }
                    }
                }
            }
        }
    }
    out
}

fn parse_gsutil_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    // gsutil ls -L output as JSON
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Some(items) = v.get("items").and_then(|x| x.as_array()) {
            for item in items {
                if let Some(name) = item.get("name").and_then(|x| x.as_str()) {
                    out.assets.push(ParsedAsset {
                        kind: "bucket".into(),
                        key: name.to_string(),
                        attrs: BTreeMap::from([(
                            "source".into(),
                            serde_json::Value::String("gsutil".into()),
                        )]),
                    });
                }
            }
        }
    }
    out
}

fn parse_az_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    // az storage container list, az vm list, etc.
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Some(arr) = v.as_array() {
            for item in arr {
                if let Some(name) = item.get("name").and_then(|x| x.as_str()) {
                    out.assets.push(ParsedAsset {
                        kind: "resource".into(),
                        key: name.to_string(),
                        attrs: BTreeMap::from([(
                            "source".into(),
                            serde_json::Value::String("az".into()),
                        )]),
                    });
                }
            }
        }
    }
    out
}

fn parse_curl_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    // curl -w "@format.json" output
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Some(url) = v.get("url_effective").and_then(|x| x.as_str()) {
            out.assets.push(ParsedAsset {
                kind: "url".into(),
                key: url.to_string(),
                attrs: BTreeMap::new(),
            });
        }
        if let Some(code) = v.get("http_code").and_then(|x| x.as_str()) {
            out.assets.last_mut().map(|a| {
                a.attrs
                    .insert("http_code".into(), serde_json::Value::String(code.into()))
            });
        }
    }
    out
}

fn parse_jq_json(raw: &str) -> ParseOutcome {
    // jq processor - just pass through to generic json parser
    parse_json(raw)
}

// ============================================================================
// Test Module
// ============================================================================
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
