use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ArtifactRef {
    pub name: String,
    pub path: String,
    pub exists: bool,
    pub schema: String,
}

pub fn artifacts_root() -> PathBuf {
    artifacts_root_for_scope("")
}

pub fn artifacts_root_for_scope(scope: &str) -> PathBuf {
    let base = std::env::var("E84N_DATA_DIR").unwrap_or_else(|_| "./data".to_string());
    let root = PathBuf::from(base).join("artifacts");
    let clean = scope.trim().trim_matches('/');
    if clean.is_empty() {
        root
    } else {
        root.join(clean)
    }
}

pub fn resolve_artifact_path(name: &str) -> PathBuf {
    // name may be "artifact:foo" or "foo" or a relative path
    let n = name.strip_prefix("artifact:").unwrap_or(name);
    let root = artifacts_root();
    root.join(n)
}

fn candidate_artifact_paths_scoped(name: &str, scope: &str) -> Vec<PathBuf> {
    let n = name.strip_prefix("artifact:").unwrap_or(name);
    let root = artifacts_root();
    let scoped_root = artifacts_root_for_scope(scope);
    let data = std::env::var("E84N_DATA_DIR").unwrap_or_else(|_| "./data".to_string());
    let data_root = PathBuf::from(&data);
    let mut cands = vec![
        scoped_root.join(n),
        root.join(n),
        data_root.join(n),
        data_root.join("artifacts").join(n),
    ];
    // common alias produced by live host probe script before contract build
    if n == "live.txt" {
        cands.push(root.join("recon_live-host-probe/live.txt"));
        cands.push(root.join("live.json")); // not same, but nearby
    }
    if n == "scope.txt" {
        cands.push(root.join("scope.txt"));
    }
    // de-dupe while preserving order
    let mut seen = std::collections::BTreeSet::new();
    cands
        .into_iter()
        .filter(|p| seen.insert(p.to_string_lossy().to_string()))
        .collect()
}

fn try_materialize_live_contract() -> Option<PathBuf> {
    let root = artifacts_root();
    let live_txt = root.join("live.txt");
    if live_txt.exists()
        && std::fs::metadata(&live_txt)
            .map(|m| m.len() > 0)
            .unwrap_or(false)
    {
        return Some(live_txt);
    }
    let probe_json = root.join("recon_live-host-probe").join("httpx.json");
    let live_json = root.join("live.json");
    let src = if probe_json.exists() {
        Some(probe_json)
    } else if live_json.exists() {
        Some(live_json.clone())
    } else {
        None
    };
    let src = src?;
    let content = std::fs::read_to_string(&src).ok()?;
    let mut urls: Vec<String> = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
            if let Some(u) = v
                .get("url")
                .and_then(|x| x.as_str())
                .or_else(|| v.get("input").and_then(|x| x.as_str()))
            {
                if u.starts_with("http") {
                    urls.push(u.to_string());
                }
            }
        }
        for cap in ["https://", "http://"] {
            if let Some(pos) = line.find(cap) {
                let rest = &line[pos..];
                let end = rest
                    .find(|c: char| c == '"' || c == '\'' || c.is_whitespace() || c == '<')
                    .unwrap_or(rest.len());
                let u = &rest[..end];
                if u.len() > cap.len() {
                    urls.push(u.to_string());
                }
            }
        }
    }
    urls.sort();
    urls.dedup();
    let _ = std::fs::create_dir_all(&root);
    if !live_json.exists() {
        let _ = std::fs::copy(&src, &live_json);
    }
    let mut out = urls.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    // write even empty? no - keep missing if empty; but create empty marker only if source existed
    if urls.is_empty() {
        // still create empty file so downstream gate can proceed with explicit empty evidence
        let _ = std::fs::write(&live_txt, b"");
        return Some(live_txt);
    }
    let _ = std::fs::write(&live_txt, out.as_bytes());
    Some(live_txt)
}

pub fn check_required_artifacts(names: &[String]) -> Result<Vec<ArtifactRef>, String> {
    check_required_artifacts_scoped(names, "")
}

pub fn check_required_artifacts_scoped(
    names: &[String],
    scope: &str,
) -> Result<Vec<ArtifactRef>, String> {
    let mut out = Vec::new();
    for n in names {
        let cands = candidate_artifact_paths_scoped(n, scope);
        let mut found: Option<PathBuf> = None;
        for p in &cands {
            let exists = p.exists() && std::fs::metadata(p).map(|m| m.is_file()).unwrap_or(false);
            if exists {
                found = Some(p.clone());
                break;
            }
        }
        // auto-materialize known contract artifacts
        if found.is_none() {
            let key = n.strip_prefix("artifact:").unwrap_or(n);
            if key == "live.txt" {
                found = try_materialize_live_contract();
            }
        }
        let display = found.clone().unwrap_or_else(|| {
            cands
                .first()
                .cloned()
                .unwrap_or_else(|| resolve_artifact_path(n))
        });
        let exists = found.is_some();
        out.push(ArtifactRef {
            name: n.clone(),
            path: display.to_string_lossy().to_string(),
            exists,
            schema: String::new(),
        });
        if !exists {
            let checked = cands
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            let key = n.strip_prefix("artifact:").unwrap_or(n);
            let hint = match key {
                "live.txt" => " Run recon.live-host-probe (Probe Live Hosts then Build Live Contract) to produce it.",
                "scope.txt" => " Run recon.scope-intake first.",
                "subs.txt" => " Run recon.subdomain-discovery or recon.dns-mapping first.",
                _ => " Run the upstream capability that provides this artifact.",
            };
            return Err(format!(
                "missing required artifact: {}. Checked: [{}].{}",
                n, checked, hint
            ));
        }
    }
    Ok(out)
}

pub fn ensure_parent(path: &Path) -> std::io::Result<()> {
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p)?;
    }
    Ok(())
}
