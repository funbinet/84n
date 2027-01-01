use std::collections::{BTreeMap, BTreeSet};

pub const KNOWN_POST_PROCESSORS: &[&str] = &[
    "lowercase",
    "strip_scheme",
    "dedupe",
    "drop_wildcard",
    "drop_out_of_scope",
    "keep_status",
    "tag_provenance",
    "unfurl",
    "jq",
    "merge_json",
    "score",
    "sort_unique",
    "truncate_lines",
    "extract_cidr",
    "extract_asn",
    "extract_tech",
    "extract_emails",
    "extract_secrets",
    "extract_ips",
    "extract_hosts",
    "extract_urls",
];

pub fn is_known_processor(name: &str) -> bool {
    KNOWN_POST_PROCESSORS.contains(&name)
}

pub fn validate_processors(names: &[String]) -> Result<(), String> {
    for n in names {
        if !is_known_processor(n) {
            return Err(format!("unknown post processor: {n}"));
        }
    }
    Ok(())
}

pub fn apply_processors(
    lines: Vec<String>,
    processors: &[String],
    ctx: &PostContext,
) -> Vec<String> {
    let mut out = lines;
    for p in processors {
        out = match p.as_str() {
            "lowercase" => out.into_iter().map(|s| s.to_lowercase()).collect(),
            "strip_scheme" => out.into_iter().map(|s| s.trim_start_matches("https://").trim_start_matches("http://").trim_end_matches('/').to_string()).collect(),
            "dedupe" => { let mut seen = BTreeSet::new(); out.into_iter().filter(|l| seen.insert(l.clone())).collect() },
            "sort_unique" => { let mut v: Vec<String> = out.into_iter().filter(|l| !l.trim().is_empty()).collect(); v.sort(); v.dedup(); v },
            "truncate_lines" => out.into_iter().take(ctx.truncate_lines.unwrap_or(5000)).collect(),
            "drop_out_of_scope" => out.into_iter().filter(|l| in_scope(l, &ctx.scope)).collect(),
            "drop_wildcard" => out.into_iter().filter(|l| !is_wildcard_hit(l, &ctx.wildcard_ips)).collect(),
            "tag_provenance" => out.into_iter().map(|l| {
                let base = l.split('\t').next().unwrap_or(&l).to_string();
                if l.contains("\tsource=") { l } else { format!("{}\tsource={}\tdepth={}\tts={}", base, ctx.source, ctx.depth, ctx.ts) }
            }).collect(),
            "unfurl" => out.into_iter().flat_map(|l| extract_domains(&l)).collect(),
            "keep_status" => out.into_iter().filter(|l| {
                let ll=l.to_lowercase();
                ll.contains(" 200 ") || ll.contains(" 301") || ll.contains(" 302") || ll.contains(" 401") || ll.contains(" 403") || ll.contains(" 405") || ll.contains("status") || ll.starts_with("http")
            }).collect(),
            "jq" => {
                // Simple jq-like filtering: if line is JSON, apply a basic filter
                // For now, pass through - full jq would need external dependency
                out
            }
            "merge_json" => {
                // Merge JSONL lines by common key (e.g., "host", "url", "ip")
                let mut merged: std::collections::BTreeMap<String, serde_json::Value> = BTreeMap::new();
                for line in out {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) {
                        if let Some(key) = v.get("host").or_else(|| v.get("url")).or_else(|| v.get("ip")).and_then(|x| x.as_str()) {
                            merged.entry(key.to_string()).or_insert_with(|| v.clone());
                        }
                    }
                }
                merged.values().map(|v| serde_json::to_string(v).unwrap_or_default()).collect()
            }
            "score" => {
                // Simple scoring based on line content
                out.into_iter().map(|l| {
                    let mut score = 0u32;
                    let ll = l.to_lowercase();
                    if ll.contains("http") { score += 10; }
                    if ll.contains("admin") || ll.contains("login") || ll.contains("api") { score += 20; }
                    if ll.contains("secret") || ll.contains("password") || ll.contains("token") || ll.contains("key") { score += 50; }
                    if ll.contains("vuln") || ll.contains("exploit") || ll.contains("cve") { score += 100; }
                    format!("{}	score={}", l, score)
                }).collect()
            }
            "extract_cidr" => {
                out.into_iter().flat_map(|l| {
                    let mut out = Vec::new();
                    // Simple CIDR pattern: x.x.x.x/yy
                    for part in l.split_whitespace() {
                        if part.contains('/') {
                            let parts: Vec<&str> = part.split('/').collect();
                            if parts.len() == 2 {
                                if let (Ok(_ip), Ok(prefix)) = (parts[0].parse::<std::net::Ipv4Addr>(), parts[1].parse::<u8>()) {
                                    if prefix <= 32 { out.push(part.to_string()); }
                                }
                            }
                        }
                    }
                    out
                }).collect()
            }
            "extract_ips" => {
                out.into_iter().flat_map(|l| {
                    let re = regex::Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap();
                    re.find_iter(&l).map(|m| m.as_str().to_string()).collect::<Vec<_>>()
                }).collect()
            }
            "extract_hosts" => {
                out.into_iter().flat_map(|l| {
                    let re = regex::Regex::new(r"\b[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+\b").unwrap();
                    re.find_iter(&l).map(|m| m.as_str().to_string()).collect::<Vec<_>>()
                }).collect()
            }
            "extract_urls" => {
                out.into_iter().flat_map(|l| {
                    let re = regex::Regex::new("https?://[^\\s\"'<>]+").unwrap();
                    re.find_iter(&l).map(|m| m.as_str().to_string()).collect::<Vec<_>>()
                }).collect()
            }
            "extract_asn" => {
                out.into_iter().flat_map(|l| {
                    let mut out = Vec::new();
                    // ASN pattern: AS12345 or asn:12345
                    for part in l.split_whitespace() {
                        let asn_like = (part.to_uppercase().starts_with("AS") && part.len() > 2 && part[2..].chars().all(|c| c.is_ascii_digit()))
                            || part.to_lowercase().starts_with("asn:");
                        if asn_like {
                            out.push(part.to_string());
                        }
                    }
                    out
                }).collect()
            }
            "extract_tech" => {
                out.into_iter().flat_map(|l| {
                    let mut out = Vec::new();
                    // Look for tech indicators
                    let tech_indicators = ["nginx", "apache", "iis", "cloudflare", "wordpress", "drupal", "joomla", "laravel", "django", "rails", "express", "react", "vue", "angular", "php", "python", "node", "java", "go", "ruby"];
                    let ll = l.to_lowercase();
                    for tech in tech_indicators {
                        if ll.contains(tech) {
                            out.push(tech.to_string());
                        }
                    }
                    out
                }).collect()
            }
            "extract_emails" => {
                out.into_iter().flat_map(|l| {
                    let mut out = Vec::new();
                    // Simple email regex
                    let email_regex = regex::Regex::new(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}").unwrap();
                    for mat in email_regex.find_iter(&l) {
                        out.push(mat.as_str().to_string());
                    }
                    out
                }).collect()
            }
            "extract_secrets" => {
                out.into_iter().flat_map(|l| {
                    let mut out = Vec::new();
                    // Look for secret patterns
                    let secret_patterns = [
                        (r"(?i)(api[_-]?key|secret|token|password|passwd|auth)[_\s:=]+([a-zA-Z0-9_\-]{16,})", "api_key"),
                        (r"(?i)(aws[_-]?access[_-]?key|aws[_-]?secret)[_\s:=]+([A-Z0-9]{20})", "aws_key"),
                        (r"(?i)(github[_-]?token|ghp_)([a-zA-Z0-9]{36,})", "github_token"),
                        (r"sk_live_[a-zA-Z0-9]{24,}", "stripe_key"),
                    ];
                    for (pattern, _typ) in secret_patterns {
                        if let Ok(re) = regex::Regex::new(pattern) {
                            for mat in re.find_iter(&l) {
                                out.push(format!("SECRET: {}", mat.as_str()));
                            }
                        }
                    }
                    out
                }).collect()
            }
            _ => out,
        };
    }
    out
}

#[derive(Debug, Clone, Default)]
pub struct PostContext {
    pub source: String,
    pub depth: String,
    pub ts: String,
    pub scope: Vec<String>,
    pub wildcard_ips: Vec<String>,
    pub truncate_lines: Option<usize>,
}

fn in_scope(line: &str, scope: &[String]) -> bool {
    if scope.is_empty() {
        return true;
    }
    let l = line.to_lowercase();
    scope.iter().any(|s| {
        let s = s.to_lowercase();
        l == s || l.ends_with(&format!(".{}", s)) || l.contains(&s)
    })
}

fn is_wildcard_hit(line: &str, wildcard_ips: &[String]) -> bool {
    if wildcard_ips.is_empty() {
        return false;
    }
    wildcard_ips.iter().any(|ip| line.contains(ip))
}

fn extract_domains(line: &str) -> Vec<String> {
    // simple URL/domain extraction
    let mut out = Vec::new();
    for token in line.split_whitespace() {
        let t = token.trim_matches(|c: char| "\"'()[]<>,;".contains(c));
        if t.starts_with("http://") || t.starts_with("https://") {
            if let Some(rest) = t.split("//").nth(1) {
                let host = rest
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .split(':')
                    .next()
                    .unwrap_or("");
                if !host.is_empty() {
                    out.push(host.to_lowercase());
                }
            }
        } else if t.contains('.') && !t.contains('/') && !t.contains(':') {
            out.push(t.to_lowercase());
        }
    }
    if out.is_empty() {
        out.push(line.to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn processors_basic() {
        let ctx = PostContext {
            source: "subfinder".into(),
            depth: "passive".into(),
            ts: "2026-01-01T00:00:00Z".into(),
            scope: vec!["example.com".into()],
            wildcard_ips: vec!["1.2.3.4".into()],
            truncate_lines: Some(10),
        };
        let lines = vec![
            "HTTPS://WWW.Example.com/".into(),
            "https://www.example.com/".into(),
            "out.other.com".into(),
        ];
        let out = apply_processors(
            lines,
            &[
                "lowercase".into(),
                "strip_scheme".into(),
                "sort_unique".into(),
                "drop_out_of_scope".into(),
            ],
            &ctx,
        );
        assert_eq!(out, vec!["www.example.com"]);
    }

    #[test]
    fn tag_provenance_adds_fields() {
        let ctx = PostContext {
            source: "crt.sh".into(),
            depth: "passive".into(),
            ts: "t".into(),
            ..Default::default()
        };
        let out = apply_processors(
            vec!["a.example.com".into()],
            &["tag_provenance".into()],
            &ctx,
        );
        assert!(out[0].contains("source=crt.sh"));
        assert!(out[0].contains("depth=passive"));
    }

    #[test]
    fn drop_wildcard_and_scope() {
        let ctx = PostContext {
            source: "dnsx".into(),
            depth: "confirm".into(),
            ts: "t".into(),
            scope: vec!["example.com".into()],
            wildcard_ips: vec!["1.2.3.4".into()],
            truncate_lines: None,
        };
        let lines = vec![
            "a.example.com 1.2.3.4".into(),
            "b.example.com 5.6.7.8".into(),
            "evil.other.com 5.6.7.8".into(),
        ];
        let out = apply_processors(
            lines,
            &[
                "drop_wildcard".into(),
                "drop_out_of_scope".into(),
                "sort_unique".into(),
            ],
            &ctx,
        );
        assert_eq!(out, vec!["b.example.com 5.6.7.8"]);
    }

    #[test]
    fn unfurl_extracts_hosts() {
        let ctx = PostContext::default();
        let out = apply_processors(
            vec!["https://api.example.com/v1?q=1".into()],
            &["unfurl".into(), "sort_unique".into()],
            &ctx,
        );
        assert_eq!(out, vec!["api.example.com".to_string()]);
    }

    #[test]
    fn fixture_processors_golden() {
        let base =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/recon");
        if !base.exists() {
            return;
        }
        let cases: Vec<(&str, Vec<&str>, PostContext)> = vec![
            ("lowercase", vec!["lowercase"], PostContext::default()),
            ("sort_unique", vec!["sort_unique"], PostContext::default()),
            (
                "drop_out_of_scope",
                vec!["drop_out_of_scope"],
                PostContext {
                    scope: vec!["example.com".into()],
                    ..Default::default()
                },
            ),
            (
                "tag_provenance",
                vec!["tag_provenance"],
                PostContext {
                    source: "subfinder".into(),
                    depth: "passive".into(),
                    ts: "2026-01-01T00:00:00Z".into(),
                    ..Default::default()
                },
            ),
            (
                "unfurl",
                vec!["unfurl", "sort_unique"],
                PostContext::default(),
            ),
        ];
        for (name, procs, ctx) in cases {
            let inp = std::fs::read_to_string(base.join(format!("{}.input", name))).unwrap();
            let exp = std::fs::read_to_string(base.join(format!("{}.expected", name))).unwrap();
            let lines: Vec<String> = inp.lines().map(|l| l.to_string()).collect();
            let got = apply_processors(
                lines,
                &procs.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                &ctx,
            );
            let got_s = got.join("\n");
            assert_eq!(got_s, exp.trim_end(), "fixture {}", name);
        }
    }
}
