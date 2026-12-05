use std::process::Stdio;
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;
use chrono::Utc;
use uuid::Uuid;

use crate::error::{E84nError, Result};
use crate::model::{ExecutionPlan, ParseStats, RunArtifacts, RunEvent, RunResult};
use crate::normalize;
use crate::parser;
use crate::store::RunStore;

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
    let data_dir = std::env::var("E84N_DATA_DIR").unwrap_or_else(|_| "./data".to_string());
    let store = RunStore::open(&data_dir, &run_id).map_err(|e| E84nError::ExecutionFailed(e.to_string()))?;
    let artifacts: RunArtifacts = store.artifacts();

    emit(&events, RunEvent::Stage { run_id: run_id.clone(), stage: "prepare".to_string(), message: "Resolving provider and inputs".to_string() });
    emit(&events, RunEvent::Status { run_id: run_id.clone(), status: "running".to_string() });

    let resolved = resolve_binary(&plan.binary);
    let binary_path = match which::which(&plan.binary).or_else(|_| which::which(&resolved)) {
        Ok(p) => p,
        Err(_) => {
            let msg = format!("Provider missing: {}", plan.binary);
            emit(&events, RunEvent::Stage { run_id: run_id.clone(), stage: "failed".to_string(), message: msg.clone() });
            return Err(E84nError::ProviderMissing(plan.binary.clone()));
        }
    };
    tracing::debug!("run {} binary resolved: {}", run_id, binary_path.display());

    emit(&events, RunEvent::Stage { run_id: run_id.clone(), stage: "execute".to_string(), message: format!("Executing {}", plan.command_preview) });

    let mut cmd = Command::new(&binary_path);
    cmd.args(&plan.argv);
    cmd.envs(&env);
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd.kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|e| {
        let msg = format!("Failed to start command: {e}");
        emit(&events, RunEvent::Stage { run_id: run_id.clone(), stage: "failed".to_string(), message: msg.clone() });
        E84nError::ExecutionFailed(format!("spawn failed: {e}"))
    })?;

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

    emit(&events, RunEvent::Stage { run_id: run_id.clone(), stage: "capture".to_string(), message: "Saving raw output".to_string() });
    let _ = store.write_raw(&stdout, &stderr);

    let status = status_override.unwrap_or_else(|| classify_exit(exit_code, &stdout, &stderr).to_string());
    let status = if status.starts_with("provider-error:") { "provider-error".to_string() } else { status };

    emit(&events, RunEvent::Stage { run_id: run_id.clone(), stage: "harvest".to_string(), message: "Parsing and generating output".to_string() });
    let parsed = normalize::normalize(parser::parse(&plan.parser, &stdout));
    let parse_stats = ParseStats {
        assets: parsed.assets.len(),
        findings: parsed.findings.len(),
        unparsed: parsed.unparsed_count,
    };

    let finished = Utc::now();
    let duration_ms = start_instant.elapsed().as_millis() as u64;
    let failure_reason = failure_reason_for(&status, exit_code, &stderr, &stdout);
    let stage = if is_success_status(&status) { "complete" } else { "failed" };

    let processed_txt = build_processed_text(plan, &status, exit_code, duration_ms, &stdout, &stderr, &parsed, &failure_reason);
    let processed_json = serde_json::json!({
        "run_id": run_id,
        "status": status,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "command_preview": plan.command_preview,
        "inputs": plan.resolved_inputs,
        "parsed": parsed,
        "parse_stats": parse_stats,
        "failure_reason": failure_reason,
        "artifacts": artifacts,
    });
    let _ = store.write_processed(&processed_txt, &processed_json);

    emit(&events, RunEvent::Parsed { run_id: run_id.clone(), assets: parse_stats.assets, findings: parse_stats.findings, unparsed: parse_stats.unparsed });
    emit(&events, RunEvent::Stage { run_id: run_id.clone(), stage: stage.to_string(), message: if stage == "complete" { "Execution completed".to_string() } else { failure_reason.clone() } });
    emit(&events, RunEvent::Completed { run_id: run_id.clone(), exit_code, status: status.clone(), duration_ms });

    let result = RunResult {
        run_id: run_id.clone(),
        capability_id: plan.capability_id.clone(),
        operation_index: plan.operation_index,
        operation_name: plan.operation_name.clone(),
        provider: plan.provider.clone(),
        command_preview: plan.command_preview.clone(),
        inputs: plan.resolved_inputs.clone(),
        exit_code,
        status,
        stdout,
        stderr,
        duration_ms,
        parsed,
        parse_stats,
        started_at: started.to_rfc3339(),
        finished_at: finished.to_rfc3339(),
        stage: stage.to_string(),
        failure_reason,
        artifacts,
    };
    let _ = store.write_manifest(&result);
    Ok(result)
}

fn build_processed_text(plan: &ExecutionPlan, status: &str, exit_code: i32, duration_ms: u64, stdout: &str, stderr: &str, parsed: &crate::model::ParseOutcome, failure_reason: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!("# 84N RUN OUTPUT\n\n"));
    out.push_str(&format!("Capability: {}\nOperation: {}\nProvider: {}\nStatus: {}\nExit: {}\nDuration: {}ms\n\n", plan.capability_id, plan.operation_name, plan.provider, status, exit_code, duration_ms));
    out.push_str("## Command\n");
    out.push_str(&plan.command_preview);
    out.push_str("\n\n## Findings\n");
    if parsed.findings.is_empty() { out.push_str("(none)\n"); }
    for f in &parsed.findings { out.push_str(&format!("- [{}] {}: {}\n", f.severity, f.title, f.detail)); }
    out.push_str("\n## Assets\n");
    if parsed.assets.is_empty() { out.push_str("(none)\n"); }
    for a in &parsed.assets { out.push_str(&format!("- {} {}\n", a.kind, a.key)); }
    if !failure_reason.is_empty() {
        out.push_str("\n## Failure Reason\n");
        out.push_str(failure_reason);
        out.push('\n');
    }
    if !stderr.trim().is_empty() {
        out.push_str("\n## Stderr\n");
        out.push_str(stderr.trim());
        out.push('\n');
    }
    if !stdout.trim().is_empty() {
        out.push_str("\n## Raw Output (excerpt/source)\n");
        out.push_str(stdout);
        out.push('\n');
    }
    out
}

fn is_success_status(status: &str) -> bool { matches!(status, "ok" | "findings-present") }

fn failure_reason_for(status: &str, exit_code: i32, stderr: &str, stdout: &str) -> String {
    if is_success_status(status) { return String::new(); }
    let line = stderr.lines().find(|l| !l.trim().is_empty())
        .or_else(|| stdout.lines().find(|l| !l.trim().is_empty()))
        .unwrap_or("");
    match status {
        "timeout" => "Command timed out before it finished. Increase timeout or narrow the target/input.".to_string(),
        "not-found" | "provider-error" if exit_code == 127 => "Provider command was not found. Install the provider or fix the command mapping.".to_string(),
        "usage" => format!("Command exited with usage/argument error. Check flags/options. {}", line).trim().to_string(),
        "provider-error" => {
            let lower = format!("{}\n{}", stderr, stdout).to_lowercase();
            if lower.contains("no such option") || lower.contains("unknown flag") || lower.contains("unrecognized") || lower.contains("invalid option") {
                format!("Command flags/options are not valid for this provider. {}", line).trim().to_string()
            } else if lower.contains("permission denied") {
                format!("Permission denied while executing command. {}", line).trim().to_string()
            } else if lower.contains("not found") {
                format!("Provider or required dependency was not found. {}", line).trim().to_string()
            } else {
                format!("Command failed during execution. {}", line).trim().to_string()
            }
        }
        _ => format!("Command failed ({status}, exit {exit_code}). {}", line).trim().to_string(),
    }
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
            let looks_error = ["[ftl]", "could not run", "fatal", "panic", "no templates provided", "template", "permission denied", "not found", "invalid", "error:", "err:", "no such option", "unknown flag", "unrecognized"]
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
            operations: vec![OperationSpec { index: 0, name: "Echo".into(), binary: "echo".into(), args: vec!["https://example.com".into(), "{value}".into()], output: "lines".into(), network: false, probe: false, stage: 1, timeout: 30, inputs: vec![] }],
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
        assert_eq!(result.stage, "complete");
    }
}
