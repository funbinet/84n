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
            "strip_scheme" => out.into_iter().map(|s| s.trim_start_matches("https://").trim_start_matches("http://").to_string()).collect(),
            "dedupe" => { let mut seen = BTreeSet::new(); out.into_iter().filter(|l| seen.insert(l.clone())).collect() },
            "sort_unique" => { let mut v: Vec<String> = out.into_iter().collect(); v.sort(); v.dedup(); v },
            "truncate_lines" => out.into_iter().take(ctx.truncate_lines.unwrap_or(5000)).collect(),
            "drop_out_of_scope" => out.into_iter().filter(|l| in_scope(l, &ctx.scope)).collect(),
            "drop_wildcard" => out.into_iter().filter(|l| !is_wildcard_hit(l, &ctx.wildcard_ips)).collect(),
            "tag_provenance" => out.into_iter().map(|l| if l.contains("\tsource=") { l } else { format!("{}\tsource={}\tdepth={}\tts={}", l, ctx.source, ctx.depth, ctx.ts) }).collect(),
            "unfurl" => out.into_iter().flat_map(|l| extract_domains(&l)).collect(),
            "keep_status" => out, // structural; handled by parser-specific flow
            "jq" | "merge_json" | "score" => out, // handled at structured stage later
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
