use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhaseSummary {
    pub id: String,
    pub name: String,
    pub capability_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilitySummary {
    pub id: String,
    pub phase: String,
    pub label: String,
    pub summary: String,
    pub risk: String,
    pub noise: String,
    #[serde(default)]
    pub binaries: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InputSpec {
    pub key: String,
    #[serde(rename = "type", default = "default_text")]
    pub input_type: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub default: String,
    #[serde(default)]
    pub help: String,
}
fn default_text() -> String {
    "text".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PostSpec {
    pub name: String,
    #[serde(default)]
    pub args: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationSpec {
    pub index: usize,
    pub name: String,
    pub binary: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default = "default_output")]
    pub output: String,
    #[serde(default)]
    pub network: bool,
    #[serde(default)]
    pub probe: bool,
    #[serde(default = "default_stage_i64")]
    pub stage: i64,
    #[serde(default)]
    pub timeout: u64,
    #[serde(default)]
    pub inputs: Vec<InputSpec>,
    // schema 3
    #[serde(default = "default_runner")]
    pub runner: String,
    #[serde(default)]
    pub script: String,
    #[serde(default)]
    pub out_file: String,
    #[serde(default)]
    pub post: Vec<String>,
    #[serde(default)]
    pub post_inputs: Vec<String>,
    #[serde(default)]
    pub success_regex: String,
    #[serde(default)]
    pub failure_regex: String,
    #[serde(default)]
    pub timeout_class: String,
    #[serde(default = "default_true")]
    pub idempotent: bool,
    #[serde(default)]
    pub depth: String,
    #[serde(default)]
    pub requires_artifacts: Vec<String>,
    #[serde(default)]
    pub provides: Vec<String>,
    #[serde(default)]
    pub artifact_schema: String,
    #[serde(default)]
    pub noise: String,
}
fn default_output() -> String {
    "lines".to_string()
}
fn default_stage_i64() -> i64 {
    1
}
fn default_runner() -> String {
    "argv".to_string()
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityDetail {
    pub id: String,
    pub phase: String,
    pub label: String,
    pub summary: String,
    pub risk: String,
    pub noise: String,
    pub mitre: Vec<String>,
    pub platforms: Vec<String>,
    pub privileges: Vec<String>,
    pub network: bool,
    pub parser: String,
    pub timeout: u64,
    pub opsec_safe: bool,
    #[serde(default)]
    pub schema: u32,
    #[serde(default)]
    pub requires_artifacts: Vec<String>,
    #[serde(default)]
    pub provides: Vec<String>,
    pub inputs: Vec<InputSpec>,
    pub operations: Vec<OperationSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionPlan {
    pub capability_id: String,
    pub operation_index: usize,
    pub operation_name: String,
    pub provider: String,
    pub binary: String,
    pub argv: Vec<String>,
    pub command_preview: String,
    pub timeout_secs: u64,
    pub parser: String,
    pub resolved_inputs: BTreeMap<String, String>,
    #[serde(default)]
    pub scope: String,
    // schema 3
    #[serde(default = "default_runner")]
    pub runner: String,
    #[serde(default)]
    pub script: String,
    #[serde(default)]
    pub out_file: String,
    #[serde(default)]
    pub post: Vec<String>,
    #[serde(default)]
    pub post_inputs: Vec<String>,
    #[serde(default)]
    pub success_regex: String,
    #[serde(default)]
    pub failure_regex: String,
    #[serde(default)]
    pub timeout_class: String,
    #[serde(default = "default_true")]
    pub idempotent: bool,
    #[serde(default)]
    pub depth: String,
    #[serde(default)]
    pub requires_artifacts: Vec<String>,
    #[serde(default)]
    pub provides: Vec<String>,
    #[serde(default)]
    pub artifact_schema: String,
    #[serde(default)]
    pub noise: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ParsedAsset {
    pub kind: String,
    pub key: String,
    #[serde(default)]
    pub attrs: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ParsedFinding {
    pub title: String,
    pub detail: String,
    pub severity: String,
    #[serde(default)]
    pub confidence: f32,
    #[serde(default)]
    pub mitre: Vec<String>,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default)]
    pub evidence: String,
    #[serde(default)]
    pub asset_ref: String,
    #[serde(default)]
    pub attrs: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ParseOutcome {
    #[serde(default)]
    pub assets: Vec<ParsedAsset>,
    #[serde(default)]
    pub findings: Vec<ParsedFinding>,
    #[serde(default)]
    pub unparsed_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RunArtifacts {
    #[serde(default)]
    pub run_dir: String,
    #[serde(default)]
    pub raw_stdout: String,
    #[serde(default)]
    pub raw_stderr: String,
    #[serde(default)]
    pub manifest: String,
    #[serde(default)]
    pub processed_txt: String,
    #[serde(default)]
    pub processed_json: String,
    #[serde(default)]
    pub proof_txt: String,
    #[serde(default)]
    pub script_path: String,
    #[serde(default)]
    pub out_file: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RunResult {
    pub run_id: String,
    pub capability_id: String,
    pub operation_index: usize,
    pub operation_name: String,
    pub provider: String,
    pub command_preview: String,
    #[serde(default)]
    pub inputs: std::collections::BTreeMap<String, String>,
    pub exit_code: i32,
    pub status: String,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub parsed: ParseOutcome,
    pub parse_stats: ParseStats,
    pub started_at: String,
    pub finished_at: String,
    #[serde(default)]
    pub stage: String,
    #[serde(default)]
    pub failure_reason: String,
    #[serde(default)]
    pub artifacts: RunArtifacts,
    #[serde(default)]
    pub proof_status: String,
    #[serde(default)]
    pub proof_line: String,
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub target_id: String,
    #[serde(default)]
    pub requested_by: String,
}

pub const SEVERITIES: &[&str] = &["critical", "high", "medium", "low", "info"];
pub const FINDING_CATEGORIES: &[&str] = &[
    "exposure",
    "misconfig",
    "vuln",
    "info_leak",
    "takeover",
    "credential_leak",
    "wildcard_dns",
    "expired_cert",
    "weak_cipher",
    "open_port",
    "default_cred",
    "debug_endpoint",
];

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ParseStats {
    pub assets: usize,
    pub findings: usize,
    pub unparsed: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemInfo {
    pub name: String,
    pub version: String,
    pub catalog_hash: String,
    pub capability_count: usize,
    pub phases: Vec<PhaseSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RunEvent {
    Status {
        run_id: String,
        status: String,
    },
    Stage {
        run_id: String,
        stage: String,
        message: String,
    },
    Stdout {
        run_id: String,
        line: String,
    },
    Stderr {
        run_id: String,
        line: String,
    },
    Parsed {
        run_id: String,
        assets: usize,
        findings: usize,
        unparsed: u32,
    },
    Completed {
        run_id: String,
        exit_code: i32,
        status: String,
        duration_ms: u64,
    },
    Error {
        run_id: String,
        message: String,
    },
}
