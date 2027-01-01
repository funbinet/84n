use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

use crate::model::{
    CapabilityDetail, CapabilitySummary, InputSpec, OperationSpec, PhaseSummary, SystemInfo,
};
use crate::post;

#[derive(Debug, Deserialize)]
struct CatalogFile {
    #[serde(default)]
    capability: Vec<CapabilityRaw>,
}

#[derive(Debug, Deserialize)]
struct CapabilityRaw {
    id: String,
    #[serde(default)]
    phase: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    risk: String,
    #[serde(default)]
    noise: String,
    #[serde(default)]
    mitre: Vec<String>,
    #[serde(default)]
    platforms: Vec<String>,
    #[serde(default)]
    privileges: Vec<String>,
    #[serde(default)]
    network: bool,
    #[serde(default = "default_parser")]
    parser: String,
    #[serde(default = "default_timeout")]
    timeout: u64,
    #[serde(default)]
    opsec_safe: bool,
    #[serde(default)]
    schema: u32,
    #[serde(default)]
    requires_artifacts: Vec<String>,
    #[serde(default)]
    provides: Vec<String>,
    #[serde(default)]
    inputs: Vec<InputRaw>,
    #[serde(default)]
    provider: Vec<ProviderRaw>,
}
fn default_parser() -> String {
    "lines".to_string()
}
fn default_timeout() -> u64 {
    900
}

#[derive(Debug, Deserialize)]
struct InputRaw {
    #[serde(default)]
    key: String,
    #[serde(rename = "type", default = "default_text")]
    input_type: String,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    default: Option<toml::Value>,
    #[serde(default)]
    help: String,
}
fn default_text() -> String {
    "text".to_string()
}

#[derive(Debug, Deserialize)]
struct ProviderRaw {
    #[serde(default)]
    binary: String,
    #[serde(default)]
    operation: Vec<OperationRaw>,
}

#[derive(Debug, Deserialize)]
struct OperationRaw {
    #[serde(default)]
    name: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default = "default_output")]
    output: String,
    #[serde(default)]
    network: bool,
    #[serde(default)]
    probe: bool,
    #[serde(default = "default_stage")]
    stage: i64,
    #[serde(default)]
    timeout: u64,
    #[serde(default)]
    inputs: Vec<InputRaw>,
    // schema 3
    #[serde(default = "default_runner")]
    runner: String,
    #[serde(default)]
    script: String,
    #[serde(default)]
    out_file: String,
    #[serde(default)]
    post: Vec<String>,
    #[serde(default)]
    post_inputs: Vec<String>,
    #[serde(default)]
    success_regex: String,
    #[serde(default)]
    failure_regex: String,
    #[serde(default)]
    timeout_class: String,
    #[serde(default = "default_true")]
    idempotent: bool,
    #[serde(default)]
    depth: String,
    #[serde(default)]
    requires_artifacts: Vec<String>,
    #[serde(default)]
    provides: Vec<String>,
    #[serde(default)]
    artifact_schema: String,
    #[serde(default)]
    noise: String,
}
fn default_output() -> String {
    "lines".to_string()
}
fn default_stage() -> i64 {
    1
}
fn default_runner() -> String {
    "argv".to_string()
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DeclaredProvider {
    pub name: String,
    pub binary: String,
}

impl<'de> serde::Deserialize<'de> for DeclaredProvider {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(serde::Deserialize)]
        struct Obj {
            #[serde(default)]
            name: String,
            #[serde(default)]
            binary: String,
        }
        let v = serde_json::Value::deserialize(deserializer)?;
        match v {
            serde_json::Value::String(s) => Ok(DeclaredProvider {
                name: s.clone(),
                binary: s,
            }),
            serde_json::Value::Object(_) => {
                let obj: Obj = serde_json::from_value(v).map_err(serde::de::Error::custom)?;
                let binary = if obj.binary.trim().is_empty() {
                    obj.name.clone()
                } else {
                    obj.binary
                };
                let name = if obj.name.trim().is_empty() {
                    binary.clone()
                } else {
                    obj.name
                };
                Ok(DeclaredProvider { name, binary })
            }
            _ => Err(serde::de::Error::custom(
                "provider must be string or object",
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Catalog {
    pub hash: String,
    capabilities: Vec<CapabilityDetail>,
    pub declared_providers: Vec<DeclaredProvider>,
}

#[derive(Debug, Deserialize)]
struct PhaseManifestFile {
    #[serde(default)]
    phase: Option<PhaseMetaRaw>,
    #[serde(default)]
    capabilities: Vec<ManifestCapabilityRaw>,
    #[serde(default)]
    providers: Vec<DeclaredProvider>,
}

#[derive(Debug, Deserialize)]
struct PhaseMetaRaw {
    #[serde(default)]
    id: String,
    #[serde(default)]
    #[allow(dead_code)]
    name: String,
}

#[derive(Debug, Deserialize)]
struct ManifestCapabilityRaw {
    id: String,
    #[serde(default)]
    phase: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    risk: String,
    #[serde(default)]
    noise: String,
    #[serde(default)]
    mitre: Vec<String>,
    #[serde(default)]
    platforms: Vec<String>,
    #[serde(default)]
    privileges: Vec<String>,
    #[serde(default)]
    network: bool,
    #[serde(default = "default_parser")]
    parser: String,
    #[serde(default = "default_timeout")]
    timeout: u64,
    #[serde(default)]
    opsec_safe: bool,
    #[serde(default)]
    schema: u32,
    #[serde(default)]
    requires_artifacts: Vec<String>,
    #[serde(default)]
    provides: Vec<String>,
    #[serde(default)]
    inputs: Vec<InputRaw>,
    #[serde(default)]
    operations: Vec<ManifestOperationRaw>,
}

#[derive(Debug, Deserialize)]
struct ManifestOperationRaw {
    #[serde(default)]
    name: String,
    #[serde(default)]
    binary: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default = "default_output")]
    output: String,
    #[serde(default)]
    network: bool,
    #[serde(default)]
    probe: bool,
    #[serde(default = "default_stage")]
    stage: i64,
    #[serde(default)]
    timeout: u64,
    #[serde(default)]
    inputs: Vec<InputRaw>,
    #[serde(default = "default_runner")]
    runner: String,
    #[serde(default)]
    script: String,
    #[serde(default)]
    out_file: String,
    #[serde(default)]
    post: Vec<String>,
    #[serde(default)]
    post_inputs: Vec<String>,
    #[serde(default)]
    success_regex: String,
    #[serde(default)]
    failure_regex: String,
    #[serde(default)]
    timeout_class: String,
    #[serde(default = "default_true")]
    idempotent: bool,
    #[serde(default)]
    depth: String,
    #[serde(default)]
    requires_artifacts: Vec<String>,
    #[serde(default)]
    provides: Vec<String>,
    #[serde(default)]
    artifact_schema: String,
    #[serde(default)]
    noise: String,
}

impl Catalog {
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read catalog: {}", path.display()))?;
        Self::load_from_str(&raw)
    }

    pub fn load_from_str(raw: &str) -> Result<Self> {
        let hash = simple_hash(raw);
        let parsed: CatalogFile = toml::from_str(raw).context("failed to parse catalog TOML")?;
        let mut capabilities = Vec::with_capacity(parsed.capability.len());
        for c in parsed.capability {
            capabilities.push(normalize_capability(c));
        }
        let cat = Self {
            hash,
            capabilities,
            declared_providers: vec![],
        };
        cat.validate()?;
        Ok(cat)
    }

    pub fn load_merged(
        phases_dir: impl AsRef<Path>,
        legacy_catalog_path: impl AsRef<Path>,
    ) -> Result<Self> {
        let phases_dir = phases_dir.as_ref();
        let mut capabilities: Vec<CapabilityDetail> = Vec::new();
        let mut seen_phases: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut hash_material = String::new();
        let mut declared_providers: Vec<DeclaredProvider> = Vec::new();

        if phases_dir.exists() {
            let mut scripts: Vec<std::path::PathBuf> = Vec::new();
            if let Ok(entries) = std::fs::read_dir(phases_dir) {
                for ent in entries.flatten() {
                    let p = ent.path();
                    if p.is_dir() {
                        if let Ok(children) = std::fs::read_dir(&p) {
                            for c in children.flatten() {
                                let cp = c.path();
                                if cp.extension().and_then(|s| s.to_str()) == Some("py") {
                                    // prefer <phase>/<phase>.py
                                    let dir_name =
                                        p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                                    let file_name =
                                        cp.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                                    if file_name == dir_name
                                        || scripts.iter().all(|x| x.parent() != cp.parent())
                                    {
                                        scripts.push(cp);
                                    }
                                }
                            }
                        }
                    } else if p.extension().and_then(|s| s.to_str()) == Some("py") {
                        scripts.push(p);
                    }
                }
            }
            scripts.sort();
            // dedupe by parent dir (one script per phase folder)
            let mut by_dir: std::collections::BTreeMap<String, std::path::PathBuf> =
                std::collections::BTreeMap::new();
            for s in scripts {
                let dir = s
                    .parent()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default();
                let fname = s
                    .file_stem()
                    .and_then(|x| x.to_str())
                    .unwrap_or("")
                    .to_string();
                let dir_name = s
                    .parent()
                    .and_then(|p| p.file_name())
                    .and_then(|x| x.to_str())
                    .unwrap_or("")
                    .to_string();
                let prefer = fname == dir_name;
                if prefer || !by_dir.contains_key(&dir) {
                    by_dir.insert(dir, s);
                }
            }
            for (_dir, script) in by_dir {
                match Self::load_manifest_script(&script) {
                    Ok((phase_id, mut caps, mut providers, raw)) => {
                        if !phase_id.is_empty() {
                            seen_phases.insert(phase_id.clone());
                        }
                        for c in &caps {
                            seen_phases.insert(c.phase.clone());
                        }
                        hash_material.push_str(&raw);
                        capabilities.append(&mut caps);
                        declared_providers.append(&mut providers);
                    }
                    Err(e) => {
                        eprintln!(
                            "[catalog] manifest load failed for {}: {:#}",
                            script.display(),
                            e
                        );
                    }
                }
            }
        }

        // B3 fallback: load legacy TOML for phases not covered by scripts
        let legacy = legacy_catalog_path.as_ref();
        if legacy.exists() {
            if let Ok(raw) = std::fs::read_to_string(legacy) {
                if let Ok(parsed) = toml::from_str::<CatalogFile>(&raw) {
                    for c in parsed.capability {
                        if seen_phases.contains(&c.phase) {
                            continue;
                        }
                        hash_material.push_str(&c.id);
                        capabilities.push(normalize_capability(c));
                    }
                }
            }
        }

        if capabilities.is_empty() {
            let legacy = legacy_catalog_path.as_ref();
            if legacy.exists() {
                return Self::load_from_file(legacy);
            }
            anyhow::bail!("no capabilities loaded from scripts and no legacy catalog found");
        }

        let hash = simple_hash(&hash_material);
        let cat = Self {
            hash,
            capabilities,
            declared_providers,
        };
        cat.validate()?;
        Ok(cat)
    }

    fn load_manifest_script(
        script: &Path,
    ) -> Result<(String, Vec<CapabilityDetail>, Vec<DeclaredProvider>, String)> {
        let output = std::process::Command::new("python3")
            .arg(script)
            .arg("--manifest")
            .output()
            .with_context(|| format!("failed to execute manifest script: {}", script.display()))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            anyhow::bail!(
                "manifest script exited with {}: {}",
                output.status,
                stderr.trim()
            );
        }
        let raw = String::from_utf8(output.stdout).context("manifest output was not utf-8")?;
        let parsed: PhaseManifestFile = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse manifest JSON from {}", script.display()))?;
        let phase_id = parsed
            .phase
            .as_ref()
            .map(|p| p.id.clone())
            .unwrap_or_default();
        let mut caps = Vec::new();
        for c in parsed.capabilities {
            caps.push(normalize_manifest_capability(c));
        }
        Ok((phase_id, caps, parsed.providers, raw))
    }

    pub fn validate(&self) -> Result<()> {
        let mut seen_cap = std::collections::BTreeSet::new();
        for c in &self.capabilities {
            if !seen_cap.insert(c.id.clone()) {
                anyhow::bail!("duplicate capability id: {}", c.id);
            }
            let mut seen_argv: std::collections::BTreeSet<String> =
                std::collections::BTreeSet::new();
            for op in &c.operations {
                let runner = op.runner.trim().to_lowercase();
                if runner != "argv" && runner != "script" {
                    anyhow::bail!("{} op {}: invalid runner '{}'", c.id, op.name, op.runner);
                }
                if !op.timeout_class.is_empty()
                    && !matches!(
                        op.timeout_class.as_str(),
                        "short" | "normal" | "long" | "crawl"
                    )
                {
                    anyhow::bail!(
                        "{} op {}: invalid timeout_class '{}'",
                        c.id,
                        op.name,
                        op.timeout_class
                    );
                }
                post::validate_processors(&op.post)
                    .map_err(|e| anyhow::anyhow!("{} op {}: {}", c.id, op.name, e))?;
                // schema 3 enforcement for recon (new/rewritten phase): require out_file
                if c.phase == "recon" && c.schema >= 3 && op.out_file.trim().is_empty() {
                    anyhow::bail!(
                        "{} op {}: schema 3 recon operation missing out_file",
                        c.id,
                        op.name
                    );
                }
                // duplicate command check
                if runner == "argv" {
                    let key = format!("argv\0{}\0{}", op.binary, op.args.join("\0"));
                    if !seen_argv.insert(key) && c.phase == "recon" && c.schema >= 3 {
                        anyhow::bail!(
                            "{}: duplicate argv pair for binary '{}' (op '{}')",
                            c.id,
                            op.binary,
                            op.name
                        );
                    }
                } else if runner == "script" {
                    let key = format!(
                        "script\0{}\0{}\0{}",
                        op.binary,
                        op.script,
                        op.args.join("\0")
                    );
                    if !seen_argv.insert(key) && c.phase == "recon" && c.schema >= 3 {
                        anyhow::bail!("{}: duplicate script command (op '{}')", c.id, op.name);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn capabilities(&self) -> Vec<CapabilitySummary> {
        self.capabilities
            .iter()
            .map(|c| {
                let mut bins: Vec<String> = c.operations.iter().map(|o| o.binary.clone()).collect();
                bins.sort();
                bins.dedup();
                CapabilitySummary {
                    id: c.id.clone(),
                    phase: c.phase.clone(),
                    label: c.label.clone(),
                    summary: c.summary.clone(),
                    risk: c.risk.clone(),
                    noise: c.noise.clone(),
                    binaries: bins,
                }
            })
            .collect()
    }

    pub fn capability(&self, id: &str) -> Option<&CapabilityDetail> {
        self.capabilities.iter().find(|c| c.id == id)
    }

    pub fn phases(&self) -> Vec<PhaseSummary> {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for c in &self.capabilities {
            *counts.entry(c.phase.clone()).or_insert(0) += 1;
        }
        counts
            .into_iter()
            .map(|(id, capability_count)| PhaseSummary {
                name: phase_name(&id).to_string(),
                id,
                capability_count,
            })
            .collect()
    }

    pub fn system_info(&self) -> SystemInfo {
        SystemInfo {
            name: "84N".to_string(),
            version: crate::VERSION.to_string(),
            catalog_hash: self.hash.clone(),
            capability_count: self.capabilities.len(),
            phases: self.phases(),
        }
    }

    pub fn phase_availability(&self) -> Vec<serde_json::Value> {
        let mut by_phase: BTreeMap<String, std::collections::BTreeSet<String>> = BTreeMap::new();
        for c in &self.capabilities {
            let entry = by_phase.entry(c.phase.clone()).or_default();
            for op in &c.operations {
                entry.insert(op.binary.clone());
            }
        }
        by_phase
            .into_iter()
            .map(|(phase, bins)| {
                let total = bins.len();
                let available = bins
                    .iter()
                    .filter(|b| crate::catalog::binary_available(b))
                    .count();
                let pct = if total == 0 {
                    0
                } else {
                    ((available as f64 / total as f64) * 100.0).round() as usize
                };
                serde_json::json!({
                    "phase": phase,
                    "name": phase_name(&phase),
                    "total_binaries": total,
                    "available_binaries": available,
                    "pct": pct,
                })
            })
            .collect()
    }
}

pub fn binary_available(name: &str) -> bool {
    let resolved = match name {
        "httpx-pd" => "httpx",
        _ => name,
    };
    if which::which(name).is_ok() || which::which(resolved).is_ok() {
        return true;
    }
    let is_script = name.ends_with(".py")
        || name.ends_with(".sh")
        || name.ends_with(".rb")
        || name.ends_with(".pl");
    if !is_script {
        return false;
    }
    for base in [
        std::env::var("E84N_SCRIPTS_DIR").unwrap_or_else(|_| "./scripts".to_string()),
        "./scripts".into(),
        "scripts".into(),
    ] {
        if std::path::PathBuf::from(base).join(name).exists() {
            return true;
        }
    }
    false
}

fn normalize_manifest_capability(c: ManifestCapabilityRaw) -> CapabilityDetail {
    let inputs = c
        .inputs
        .into_iter()
        .map(|i| InputSpec {
            key: i.key,
            input_type: i.input_type,
            required: i.required,
            default: i.default.map(toml_value_to_string).unwrap_or_default(),
            help: i.help,
        })
        .collect();
    let mut operations = Vec::new();
    for (index, op) in c.operations.into_iter().enumerate() {
        let op_inputs = op
            .inputs
            .into_iter()
            .map(|i| InputSpec {
                key: i.key,
                input_type: i.input_type,
                required: i.required,
                default: i.default.map(toml_value_to_string).unwrap_or_default(),
                help: i.help,
            })
            .collect();
        operations.push(OperationSpec {
            index,
            name: op.name,
            binary: op.binary,
            args: op.args,
            output: op.output,
            network: op.network,
            probe: op.probe,
            stage: op.stage,
            timeout: if op.timeout == 0 {
                c.timeout
            } else {
                op.timeout
            },
            inputs: op_inputs,
            runner: op.runner,
            script: op.script,
            out_file: op.out_file,
            post: op.post,
            post_inputs: op.post_inputs,
            success_regex: op.success_regex,
            failure_regex: op.failure_regex,
            timeout_class: op.timeout_class,
            idempotent: op.idempotent,
            depth: op.depth,
            requires_artifacts: op.requires_artifacts,
            provides: op.provides,
            artifact_schema: op.artifact_schema,
            noise: op.noise,
        });
    }
    CapabilityDetail {
        id: c.id,
        phase: c.phase,
        label: c.label,
        summary: c.summary,
        risk: c.risk,
        noise: c.noise,
        mitre: c.mitre,
        platforms: c.platforms,
        privileges: c.privileges,
        network: c.network,
        parser: c.parser,
        timeout: c.timeout,
        opsec_safe: c.opsec_safe,
        schema: c.schema,
        requires_artifacts: c.requires_artifacts,
        provides: c.provides,
        inputs,
        operations,
    }
}

fn normalize_capability(c: CapabilityRaw) -> CapabilityDetail {
    let inputs = c
        .inputs
        .into_iter()
        .map(|i| InputSpec {
            key: i.key,
            input_type: i.input_type,
            required: i.required,
            default: i.default.map(toml_value_to_string).unwrap_or_default(),
            help: i.help,
        })
        .collect();

    let mut operations = Vec::new();
    let mut index = 0usize;
    for p in c.provider {
        let binary = p.binary;
        for op in p.operation {
            let op_inputs = op
                .inputs
                .into_iter()
                .map(|i| InputSpec {
                    key: i.key,
                    input_type: i.input_type,
                    required: i.required,
                    default: i.default.map(toml_value_to_string).unwrap_or_default(),
                    help: i.help,
                })
                .collect();
            operations.push(OperationSpec {
                index,
                name: op.name,
                binary: binary.clone(),
                args: op.args,
                output: op.output,
                network: op.network,
                probe: op.probe,
                stage: op.stage,
                timeout: if op.timeout == 0 {
                    c.timeout
                } else {
                    op.timeout
                },
                inputs: op_inputs,
                runner: op.runner,
                script: op.script,
                out_file: op.out_file,
                post: op.post,
                post_inputs: op.post_inputs,
                success_regex: op.success_regex,
                failure_regex: op.failure_regex,
                timeout_class: op.timeout_class,
                idempotent: op.idempotent,
                depth: op.depth,
                requires_artifacts: op.requires_artifacts,
                provides: op.provides,
                artifact_schema: op.artifact_schema,
                noise: op.noise,
            });
            index += 1;
        }
    }

    CapabilityDetail {
        id: c.id,
        phase: c.phase,
        label: c.label,
        summary: c.summary,
        risk: c.risk,
        noise: c.noise,
        mitre: c.mitre,
        platforms: c.platforms,
        privileges: c.privileges,
        network: c.network,
        parser: c.parser,
        timeout: c.timeout,
        opsec_safe: c.opsec_safe,
        schema: c.schema,
        requires_artifacts: c.requires_artifacts,
        provides: c.provides,
        inputs,
        operations,
    }
}

fn toml_value_to_string(v: toml::Value) -> String {
    match v {
        toml::Value::String(s) => s,
        toml::Value::Integer(i) => i.to_string(),
        toml::Value::Float(f) => f.to_string(),
        toml::Value::Boolean(b) => b.to_string(),
        other => other.to_string(),
    }
}

fn phase_name(id: &str) -> &str {
    match id {
        "recon" => "Reconnaissance",
        "surface" => "Attack Surface",
        "vulnerability" => "Vulnerability",
        "payload" => "Payload",
        "escalation" => "Escalation",
        "credentials" => "Credentials",
        "lateral" => "Lateral",
        "persistence" => "Persistence",
        "exploitation" => "Exploitation",
        "wireless" => "Wireless",
        "ctf" => "CTF Challenges",
        _ => id,
    }
}

fn simple_hash(input: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in input.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{:016x}", hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_minimal_catalog() {
        let toml = r#"
[[capability]]
id = "recon.example"
phase = "recon"
label = "EXAMPLE"
summary = "Example"
risk = "R0"
noise = "silent"
timeout = 60
inputs = [{ key = "domain", type = "domain", required = true }]
[[capability.provider]]
binary = "echo"
[[capability.provider.operation]]
name = "Run"
args = ["{domain}"]
output = "lines"
"#;
        let cat = Catalog::load_from_str(toml).unwrap();
        assert_eq!(cat.capabilities().len(), 1);
        assert_eq!(cat.phases().len(), 1);
        let cap = cat.capability("recon.example").unwrap();
        assert_eq!(cap.operations.len(), 1);
        assert_eq!(cap.operations[0].binary, "echo");
    }
}
