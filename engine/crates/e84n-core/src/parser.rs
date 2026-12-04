use std::collections::BTreeMap;
use crate::model::{ParseOutcome, ParsedAsset, ParsedFinding};

pub fn parse(parser: &str, raw: &str) -> ParseOutcome {
    match parser {
        "json" | "jsonl" => parse_json(raw),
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
        let kind = if looks_like_url(t) {
            "url"
        } else if looks_like_ip(t) {
            "ip"
        } else if looks_like_domain(t) {
            "domain"
        } else {
            "text"
        };

        if kind == "text" {
            out.unparsed_count += 1;
        } else {
            out.assets.push(ParsedAsset {
                kind: kind.to_string(),
                key: t.to_string(),
                attrs: BTreeMap::new(),
            });
        }
    }
    out
}

fn parse_json(raw: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) else {
        return parse_lines(raw);
    };

    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                ingest_json_value(&item, &mut out);
            }
        }
        serde_json::Value::Object(_) => ingest_json_value(&value, &mut out),
        _ => out.unparsed_count += 1,
    }
    out
}

fn ingest_json_value(value: &serde_json::Value, out: &mut ParseOutcome) {
    let Some(obj) = value.as_object() else {
        out.unparsed_count += 1;
        return;
    };

    if let (Some(kind), Some(key)) = (
        obj.get("kind").and_then(|v| v.as_str()),
        obj.get("key").and_then(|v| v.as_str()),
    ) {
        out.assets.push(ParsedAsset {
            kind: kind.to_string(),
            key: key.to_string(),
            attrs: BTreeMap::new(),
        });
        return;
    }

    if let (Some(title), Some(detail)) = (
        obj.get("title").and_then(|v| v.as_str()),
        obj.get("detail").and_then(|v| v.as_str()),
    ) {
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

    if let Some(assets) = obj.get("assets").and_then(|v| v.as_array()) {
        for a in assets { ingest_json_value(a, out); }
    }
    if let Some(findings) = obj.get("findings").and_then(|v| v.as_array()) {
        for f in findings { ingest_json_value(f, out); }
    }
    if obj.get("assets").is_none() && obj.get("findings").is_none() {
        out.unparsed_count += 1;
    }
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
}
