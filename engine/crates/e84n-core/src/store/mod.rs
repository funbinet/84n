use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Serialize;

use crate::model::{RunArtifacts, RunResult};

#[derive(Debug, Clone)]
pub struct RunStore {
    root: PathBuf,
}

impl RunStore {
    pub fn open(base_dir: impl AsRef<Path>, run_id: &str) -> Result<Self> {
        Self::open_scoped(base_dir, "", run_id)
    }

    pub fn open_scoped(base_dir: impl AsRef<Path>, scope: &str, run_id: &str) -> Result<Self> {
        let clean_scope = scope.trim().trim_matches('/');
        let root = if clean_scope.is_empty() {
            base_dir.as_ref().join("runs").join(run_id)
        } else {
            base_dir
                .as_ref()
                .join("runs")
                .join(clean_scope)
                .join(run_id)
        };
        fs::create_dir_all(root.join("raw"))
            .with_context(|| format!("create run dir {}", root.display()))?;
        fs::create_dir_all(root.join("output"))
            .with_context(|| format!("create run output dir {}", root.display()))?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn raw_stdout_path(&self) -> PathBuf {
        self.root.join("raw/stdout.txt")
    }
    pub fn raw_stderr_path(&self) -> PathBuf {
        self.root.join("raw/stderr.txt")
    }
    pub fn manifest_path(&self) -> PathBuf {
        self.root.join("manifest.json")
    }
    pub fn plan_path(&self) -> PathBuf {
        self.root.join("plan.json")
    }
    pub fn processed_txt_path(&self) -> PathBuf {
        self.root.join("output/processed.txt")
    }
    pub fn processed_json_path(&self) -> PathBuf {
        self.root.join("output/processed.json")
    }
    pub fn proof_path(&self) -> PathBuf {
        self.root.join("proof.txt")
    }
    pub fn script_path(&self) -> PathBuf {
        self.root.join("op.sh")
    }

    pub fn artifacts(&self) -> RunArtifacts {
        RunArtifacts {
            run_dir: self.root.to_string_lossy().to_string(),
            raw_stdout: self.raw_stdout_path().to_string_lossy().to_string(),
            raw_stderr: self.raw_stderr_path().to_string_lossy().to_string(),
            manifest: self.manifest_path().to_string_lossy().to_string(),
            processed_txt: self.processed_txt_path().to_string_lossy().to_string(),
            processed_json: self.processed_json_path().to_string_lossy().to_string(),
            proof_txt: self.proof_path().to_string_lossy().to_string(),
            script_path: self.script_path().to_string_lossy().to_string(),
            out_file: String::new(),
        }
    }

    pub fn write_script(&self, script: &str) -> Result<()> {
        write_atomic(&self.script_path(), script.as_bytes())
    }

    pub fn write_proof(&self, text: &str) -> Result<()> {
        write_atomic(&self.proof_path(), text.as_bytes())
    }

    pub fn write_raw(&self, stdout: &str, stderr: &str) -> Result<()> {
        write_atomic(&self.raw_stdout_path(), stdout.as_bytes())?;
        write_atomic(&self.raw_stderr_path(), stderr.as_bytes())?;
        Ok(())
    }

    pub fn write_manifest(&self, result: &RunResult) -> Result<()> {
        let json = serde_json::to_vec_pretty(result).context("serialize manifest")?;
        write_atomic(&self.manifest_path(), &json)
    }

    pub fn write_plan(&self, plan: &impl Serialize) -> Result<()> {
        let json = serde_json::to_vec_pretty(plan).context("serialize plan")?;
        write_atomic(&self.plan_path(), &json)
    }

    pub fn write_processed(&self, text: &str, json_value: &impl Serialize) -> Result<()> {
        write_atomic(&self.processed_txt_path(), text.as_bytes())?;
        let json = serde_json::to_vec_pretty(json_value).context("serialize processed json")?;
        write_atomic(&self.processed_json_path(), &json)
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = fs::File::create(&tmp).with_context(|| format!("create tmp {}", tmp.display()))?;
    f.write_all(bytes)
        .with_context(|| format!("write tmp {}", tmp.display()))?;
    f.sync_all().ok();
    fs::rename(&tmp, path)
        .with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))?;
    Ok(())
}
