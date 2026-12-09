use std::path::{Path, PathBuf};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ArtifactRef {
    pub name: String,
    pub path: String,
    pub exists: bool,
    pub schema: String,
}

pub fn artifacts_root() -> PathBuf {
    let base = std::env::var("E84N_DATA_DIR").unwrap_or_else(|_| "./data".to_string());
    PathBuf::from(base).join("artifacts")
}

pub fn resolve_artifact_path(name: &str) -> PathBuf {
    // name may be "artifact:foo" or "foo" or a relative path
    let n = name.strip_prefix("artifact:").unwrap_or(name);
    let root = artifacts_root();
    let p = root.join(n);
    p
}

pub fn check_required_artifacts(names: &[String]) -> Result<Vec<ArtifactRef>, String> {
    let mut out = Vec::new();
    for n in names {
        let p = resolve_artifact_path(n);
        let exists = p.exists() && std::fs::metadata(&p).map(|m| m.len() > 0 || m.is_file()).unwrap_or(false);
        out.push(ArtifactRef { name: n.clone(), path: p.to_string_lossy().to_string(), exists, schema: String::new() });
        if !exists {
            return Err(format!("missing required artifact: {} (expected at {})", n, p.display()));
        }
    }
    Ok(out)
}

pub fn ensure_parent(path: &Path) -> std::io::Result<()> {
    if let Some(p) = path.parent() { std::fs::create_dir_all(p)?; }
    Ok(())
}
