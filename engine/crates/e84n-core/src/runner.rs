use std::process::Stdio;
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;
use chrono::Utc;
use uuid::Uuid;

use crate::error::{E84nError, Result};
use crate::model::{ExecutionPlan, ParseStats, RunEvent, RunResult};
use crate::normalize;
use crate::parser;

pub async fn run_plan(plan: &ExecutionPlan) -> Result<RunResult> {
    run_plan_with_events(plan, None, None, std::collections::BTreeMap::new()).await
}

pub async fn run_plan_with_events(
    plan: &ExecutionPlan,
    events: Option<mpsc::UnboundedSender<RunEvent>>,
    run_id_override: Option<String>,
    env: std::collections::BTreeMap<String, String>,
) -> Result<RunResult> {
    let run_id = run_id_override.unwrap_or_else(|| format!("run_{}", Uuid::new_v4().simple()));
    let started = Utc::now();
    let start_instant = Instant::now();

    let resolved = resolve_binary(&plan.binary);
    let binary_path = which::which(&plan.binary)
        .or_else(|_| which::which(&resolved))
        .map_err(|_| E84nError::ProviderMissing(plan.binary.clone()))?;
    tracing::debug!("run {} binary resolved: {}", run_id, binary_path.display());

    let mut cmd = Command::new(&binary_path);
    cmd.args(&plan.argv);
    cmd.envs(&env);
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd.kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|e| E84nError::ExecutionFailed(format!("spawn failed: {e}")))?;
    emit(&events, RunEvent::Status { run_id: run_id.clone(), status: "running".to_string() });

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let run_id_out = run_id.clone();
    let run_id_err = run_id.clone();
    let ev_out = events.clone();
    let ev_err = events.clone();

    let out_task = tokio::spawn(async move {
        let mut lines = Vec::new();
        if let Some(stdout) = stdout_pipe {
            let mut reader = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                emit(&ev_out, RunEvent::Stdout { run_id: run_id_out.clone(), line: line.clone() });
                lines.push(line);
            }
        }
        lines
    });

    let err_task = tokio::spawn(async move {
        let mut lines = Vec::new();
        if let Some(stderr) = stderr_pipe {
            let mut reader = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                emit(&ev_err, RunEvent::Stderr { run_id: run_id_err.clone(), line: line.clone() });
                lines.push(line);
            }
        }
        lines
    });

    let timeout = std::time::Duration::from_secs(plan.timeout_secs.max(1));
    let wait_result = tokio::time::timeout(timeout, child.wait()).await;
    let (exit_code, status_override) = match wait_result {
        Ok(Ok(status)) => (status.code().unwrap_or(-1), None),
        Ok(Err(e)) => (-1, Some(format!("provider-error:{e}"))),
        Err(_) => {
            let _ = child.kill().await;
            (124, Some("timeout".to_string()))
        }
    };

    let stdout_lines = out_task.await.unwrap_or_default();
    let stderr_lines = err_task.await.unwrap_or_default();
    let stdout = cap_string(&stdout_lines.join("\n"), 64 * 1024 * 1024);
    let stderr = if let Some(ref s) = status_override {
        if s == "timeout" { "Process timed out".to_string() } else { cap_string(&stderr_lines.join("\n"), 8 * 1024 * 1024) }
    } else {
        cap_string(&stderr_lines.join("\n"), 8 * 1024 * 1024)
    };

    let status = status_override.unwrap_or_else(|| classify_exit(exit_code, &stdout, &stderr).to_string());
    let status = if status.starts_with("provider-error:") { "provider-error".to_string() } else { status };
    let parsed = normalize::normalize(parser::parse(&plan.parser, &stdout));
    let parse_stats = ParseStats {
        assets: parsed.assets.len(),
        findings: parsed.findings.len(),
        unparsed: parsed.unparsed_count,
    };
    let finished = Utc::now();
    let duration_ms = start_instant.elapsed().as_millis() as u64;

    emit(&events, RunEvent::Parsed { run_id: run_id.clone(), assets: parse_stats.assets, findings: parse_stats.findings, unparsed: parse_stats.unparsed });
    emit(&events, RunEvent::Completed { run_id: run_id.clone(), exit_code, status: status.clone(), duration_ms });

    let failure_reason = if status == "ok" || status == "findings-present" { String::new() } else { stderr.lines().next().unwrap_or(status.as_str()).to_string() };
    Ok(RunResult {
        run_id,
        capability_id: plan.capability_id.clone(),
        operation_index: plan.operation_index,
        operation_name: plan.operation_name.clone(),
        provider: plan.provider.clone(),
        command_preview: plan.command_preview.clone(),
        inputs: plan.resolved_inputs.clone(),
        exit_code,
        status: status.clone(),
        stdout,
        stderr,
        duration_ms,
        parsed,
        parse_stats,
        started_at: started.to_rfc3339(),
        finished_at: finished.to_rfc3339(),
        stage: if status == "ok" || status == "findings-present" { "complete".to_string() } else { "failed".to_string() },
        failure_reason,
        artifacts: crate::model::RunArtifacts::default(),
    })
}


fn resolve_binary(name: &str) -> String {
    match name {
        "httpx-pd" => "httpx".to_string(),
        _ => name.to_string(),
    }
}
fn cap_string(s: &str, max: usize) -> String {
    if s.len() > max { s[..max].to_string() } else { s.to_string() }
}

fn emit(events: &Option<mpsc::UnboundedSender<RunEvent>>, event: RunEvent) {
    if let Some(tx) = events {
        let _ = tx.send(event);
    }
}

fn classify_exit(code: i32, stdout: &str, stderr: &str) -> &'static str {
    match code {
        0 => "ok",
        1 => {
            let err = format!("{}\n{}", stdout, stderr).to_lowercase();
            let looks_error = ["[ftl]", "could not run", "fatal", "panic", "no templates provided", "template", "permission denied", "not found", "invalid", "error:", "err:"]
                .iter().any(|k| err.contains(k));
            let has_output = !stdout.trim().is_empty();
            if looks_error && !has_output { "provider-error" } else { "findings-present" }
        }
        2 => "usage",
        124 => "timeout",
        126 => "not-executable",
        127 => "not-found",
        130 => "cancelled",
        _ => "provider-error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatch;
    use crate::model::{CapabilityDetail, InputSpec, OperationSpec};
    use std::collections::BTreeMap;

    #[tokio::test]
    async fn dry_run_and_execute_echo() {
        let cap = CapabilityDetail {
            id: "test.echo".into(), phase: "recon".into(), label: "ECHO".into(),
            summary: "".into(), risk: "R0".into(), noise: "silent".into(),
            mitre: vec![], platforms: vec![], privileges: vec![], network: false,
            parser: "lines".into(), timeout: 30, opsec_safe: true,
            inputs: vec![InputSpec { key: "value".into(), input_type: "text".into(), required: true, default: "".into(), help: "".into() }],
            operations: vec![OperationSpec { index: 0, name: "Echo".into(), binary: "echo".into(), args: vec!["https://example.com".into(), "{value}".into()], output: "lines".into(), network: false, probe: false, stage: 1, timeout: 30 }],
        };
        let mut inputs = BTreeMap::new();
        inputs.insert("value".into(), "hello".into());
        let plan = dispatch::plan_operation(&cap, 0, &inputs).unwrap();
        assert_eq!(plan.command_preview, "echo https://example.com hello");
        let result = run_plan(&plan).await.unwrap();
        assert_eq!(result.exit_code, 0);
        assert_eq!(result.status, "ok");
        assert!(result.stdout.contains("https://example.com"));
        assert_eq!(result.parse_stats.assets, 1);
    }
}

