use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

use crate::model::{CapabilityDetail, CapabilitySummary, InputSpec, OperationSpec, PhaseSummary, SystemInfo};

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
    inputs: Vec<InputRaw>,
    #[serde(default)]
    provider: Vec<ProviderRaw>,
}
fn default_parser() -> String { "lines".to_string() }
fn default_timeout() -> u64 { 900 }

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
fn default_text() -> String { "text".to_string() }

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
}
fn default_output() -> String { "lines".to_string() }
fn default_stage() -> i64 { 1 }

#[derive(Debug, Clone)]
pub struct Catalog {
    pub hash: String,
    capabilities: Vec<CapabilityDetail>,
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
        Ok(Self { hash, capabilities })
    }

    pub fn capabilities(&self) -> Vec<CapabilitySummary> {
        self.capabilities.iter().map(|c| {
            let mut bins: Vec<String> = c.operations.iter().map(|o| o.binary.clone()).collect();
            bins.sort();
            bins.dedup();
            CapabilitySummary {
                id: c.id.clone(), phase: c.phase.clone(), label: c.label.clone(),
                summary: c.summary.clone(), risk: c.risk.clone(), noise: c.noise.clone(),
                binaries: bins,
            }
        }).collect()
    }

    pub fn capability(&self, id: &str) -> Option<&CapabilityDetail> {
        self.capabilities.iter().find(|c| c.id == id)
    }

    pub fn phases(&self) -> Vec<PhaseSummary> {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for c in &self.capabilities {
            *counts.entry(c.phase.clone()).or_insert(0) += 1;
        }
        counts.into_iter().map(|(id, capability_count)| PhaseSummary {
            name: phase_name(&id).to_string(), id, capability_count,
        }).collect()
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
        by_phase.into_iter().map(|(phase, bins)| {
            let total = bins.len();
            let available = bins.iter().filter(|b| crate::catalog::binary_available(b)).count();
            let pct = if total == 0 { 0 } else { ((available as f64 / total as f64) * 100.0).round() as usize };
            serde_json::json!({
                "phase": phase,
                "name": phase_name(&phase),
                "total_binaries": total,
                "available_binaries": available,
                "pct": pct,
            })
        }).collect()
    }
}

pub fn binary_available(name: &str) -> bool {
    let resolved = match name {
        "httpx-pd" => "httpx",
        _ => name,
    };
    if which::which(name).is_ok() || which::which(resolved).is_ok() { return true; }
    let is_script = name.ends_with(".py") || name.ends_with(".sh") || name.ends_with(".rb") || name.ends_with(".pl");
    if !is_script { return false; }
    for base in [std::env::var("E84N_SCRIPTS_DIR").unwrap_or_else(|_| "./scripts".to_string()), "./scripts".into(), "scripts".into()] {
        if std::path::PathBuf::from(base).join(name).exists() { return true; }
    }
    false
}

fn normalize_capability(c: CapabilityRaw) -> CapabilityDetail {
    let inputs = c.inputs.into_iter().map(|i| InputSpec {
        key: i.key,
        input_type: i.input_type,
        required: i.required,
        default: i.default.map(toml_value_to_string).unwrap_or_default(),
        help: i.help,
    }).collect();

    let mut operations = Vec::new();
    let mut index = 0usize;
    for p in c.provider {
        let binary = p.binary;
        for op in p.operation {
            let op_inputs = op.inputs.into_iter().map(|i| InputSpec {
                key: i.key,
                input_type: i.input_type,
                required: i.required,
                default: i.default.map(toml_value_to_string).unwrap_or_default(),
                help: i.help,
            }).collect();
            operations.push(OperationSpec {
                index,
                name: op.name,
                binary: binary.clone(),
                args: op.args,
                output: op.output,
                network: op.network,
                probe: op.probe,
                stage: op.stage,
                timeout: if op.timeout == 0 { c.timeout } else { op.timeout },
                inputs: op_inputs,
            });
            index += 1;
        }
    }

    CapabilityDetail {
        id: c.id, phase: c.phase, label: c.label, summary: c.summary,
        risk: c.risk, noise: c.noise, mitre: c.mitre, platforms: c.platforms,
        privileges: c.privileges, network: c.network, parser: c.parser,
        timeout: c.timeout, opsec_safe: c.opsec_safe, inputs, operations,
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
