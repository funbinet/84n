use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStage {
    Prepare,
    Execute,
    Capture,
    Harvest,
    Complete,
    Failed,
}

impl RunStage {
    pub fn as_str(self) -> &'static str {
        match self {
            RunStage::Prepare => "prepare",
            RunStage::Execute => "execute",
            RunStage::Capture => "capture",
            RunStage::Harvest => "harvest",
            RunStage::Complete => "complete",
            RunStage::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionRecord {
    pub run_id: String,
    pub capability_id: String,
    pub operation_index: usize,
    pub operation_name: String,
    pub provider: String,
    pub command: String,
    pub status: String,
    pub exit_code: i32,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
    pub stdout_bytes: usize,
    pub stderr_bytes: usize,
    #[serde(default)]
    pub failure_reason: String,
}
