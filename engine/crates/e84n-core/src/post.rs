use std::collections::BTreeSet;

pub const KNOWN_POST_PROCESSORS: &[&str] = &[
    "lowercase","strip_scheme","dedupe","drop_wildcard","drop_out_of_scope","keep_status",
    "tag_provenance","unfurl","jq","merge_json","score","sort_unique","truncate_lines",
];

pub fn is_known_processor(name: &str) -> bool {
    KNOWN_POST_PROCESSORS.iter().any(|p| *p == name)
}

pub fn validate_processors(names: &[String]) -> Result<(), String> {
    for n in names { if !is_known_processor(n) { return Err(format!("unknown post processor: {n}")); } }
    Ok(())
}

pub fn apply_processors(lines: Vec<String>, processors: &[String], ctx: &PostContext) -> Vec<String> {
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
            "jq" => out, // structured jq handled externally; keep deterministic passthrough
            "merge_json" => out,
            "score" => out,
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
    if scope.is_empty() { return true; }
    let l = line.to_lowercase();
    scope.iter().any(|s| {
        let s = s.to_lowercase();
        l == s || l.ends_with(&format!(".{}", s)) || l.contains(&s)
    })
}

fn is_wildcard_hit(line: &str, wildcard_ips: &[String]) -> bool {
    if wildcard_ips.is_empty() { return false; }
    wildcard_ips.iter().any(|ip| line.contains(ip))
}

fn extract_domains(line: &str) -> Vec<String> {
    // simple URL/domain extraction
    let mut out = Vec::new();
    for token in line.split_whitespace() {
        let t = token.trim_matches(|c: char| "\"'()[]<>,;".contains(c));
        if t.starts_with("http://") || t.starts_with("https://") {
            if let Some(rest) = t.split("//").nth(1) {
                let host = rest.split('/').next().unwrap_or("").split(':').next().unwrap_or("");
                if !host.is_empty() { out.push(host.to_lowercase()); }
            }
        } else if t.contains('.') && !t.contains('/') && !t.contains(':') {
            out.push(t.to_lowercase());
        }
    }
    if out.is_empty() { out.push(line.to_string()); }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn processors_basic() {
        let ctx = PostContext { source: "subfinder".into(), depth: "passive".into(), ts: "2026-01-01T00:00:00Z".into(), scope: vec!["example.com".into()], wildcard_ips: vec!["1.2.3.4".into()], truncate_lines: Some(10) };
        let lines = vec!["HTTPS://WWW.Example.com/".into(), "https://www.example.com/".into(), "out.other.com".into()];
        let out = apply_processors(lines, &["lowercase".into(),"strip_scheme".into(),"sort_unique".into(),"drop_out_of_scope".into()], &ctx);
        assert_eq!(out, vec!["www.example.com"]);
    }

    #[test]
    fn tag_provenance_adds_fields() {
        let ctx = PostContext { source: "crt.sh".into(), depth: "passive".into(), ts: "t".into(), ..Default::default() };
        let out = apply_processors(vec!["a.example.com".into()], &["tag_provenance".into()], &ctx);
        assert!(out[0].contains("source=crt.sh"));
        assert!(out[0].contains("depth=passive"));
    }

    #[test]
    fn drop_wildcard_and_scope() {
        let ctx = PostContext { source: "dnsx".into(), depth: "confirm".into(), ts: "t".into(), scope: vec!["example.com".into()], wildcard_ips: vec!["1.2.3.4".into()], truncate_lines: None };
        let lines = vec!["a.example.com 1.2.3.4".into(), "b.example.com 5.6.7.8".into(), "evil.other.com 5.6.7.8".into()];
        let out = apply_processors(lines, &["drop_wildcard".into(),"drop_out_of_scope".into(),"sort_unique".into()], &ctx);
        assert_eq!(out, vec!["b.example.com 5.6.7.8"]);
    }

    #[test]
    fn unfurl_extracts_hosts() {
        let ctx = PostContext::default();
        let out = apply_processors(vec!["https://api.example.com/v1?q=1".into()], &["unfurl".into(),"sort_unique".into()], &ctx);
        assert_eq!(out, vec!["api.example.com".to_string()]);
    }

    #[test]
    fn fixture_processors_golden() {
        let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/recon");
        if !base.exists() { return; }
        let cases: Vec<(&str, Vec<&str>, PostContext)> = vec![
            ("lowercase", vec!["lowercase"], PostContext::default()),
            ("sort_unique", vec!["sort_unique"], PostContext::default()),
            ("drop_out_of_scope", vec!["drop_out_of_scope"], PostContext { scope: vec!["example.com".into()], ..Default::default() }),
            ("tag_provenance", vec!["tag_provenance"], PostContext { source:"subfinder".into(), depth:"passive".into(), ts:"2026-01-01T00:00:00Z".into(), ..Default::default() }),
            ("unfurl", vec!["unfurl","sort_unique"], PostContext::default()),
        ];
        for (name, procs, ctx) in cases {
            let inp = std::fs::read_to_string(base.join(format!("{}.input", name))).unwrap();
            let exp = std::fs::read_to_string(base.join(format!("{}.expected", name))).unwrap();
            let lines: Vec<String> = inp.lines().map(|l| l.to_string()).collect();
            let got = apply_processors(lines, &procs.iter().map(|s| s.to_string()).collect::<Vec<_>>(), &ctx);
            let got_s = got.join("\n");
            assert_eq!(got_s, exp.trim_end(), "fixture {}", name);
        }
    }
}
