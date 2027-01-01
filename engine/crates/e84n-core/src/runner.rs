use chrono::Utc;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::error::{E84nError, Result};
use crate::harvest;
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
    run_plan_with_events_cancel(plan, events, run_id_override, env, None).await
}

pub async fn run_plan_with_events_cancel(
    plan: &ExecutionPlan,
    events: Option<mpsc::UnboundedSender<RunEvent>>,
    run_id_override: Option<String>,
    env: std::collections::BTreeMap<String, String>,
    mut cancel_rx: Option<tokio::sync::oneshot::Receiver<()>>,
) -> Result<RunResult> {
    let run_id = run_id_override.unwrap_or_else(|| format!("run_{}", Uuid::new_v4().simple()));
    let started = Utc::now();
    let start_instant = Instant::now();
    let data_dir = std::env::var("E84N_DATA_DIR").unwrap_or_else(|_| "./data".to_string());
    let store = RunStore::open_scoped(&data_dir, &plan.scope, &run_id)
        .map_err(|e| E84nError::ExecutionFailed(e.to_string()))?;
    let artifacts: RunArtifacts = store.artifacts();
    let _ = store.write_plan(plan);

    emit(
        &events,
        RunEvent::Stage {
            run_id: run_id.clone(),
            stage: "prepare".to_string(),
            message: "Resolving provider and inputs".to_string(),
        },
    );
    emit(
        &events,
        RunEvent::Status {
            run_id: run_id.clone(),
            status: "running".to_string(),
        },
    );

    let mut script_path_written: Option<String> = None;
    // Resume marker: non-idempotent actions skip re-exec when proven out_file exists
    if !plan.idempotent && !plan.out_file.trim().is_empty() {
        let of = if std::path::Path::new(&plan.out_file).is_absolute() {
            PathBuf::from(&plan.out_file)
        } else {
            std::path::PathBuf::from(&artifacts.run_dir).join(&plan.out_file)
        };
        let of = if of.exists() {
            of
        } else {
            crate::artifact::resolve_artifact_path(
                of.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&plan.out_file),
            )
        };
        if of.exists() {
            if let Ok(content) = std::fs::read_to_string(&of) {
                if !content.trim().is_empty() && !content.starts_with("empty_reason:") {
                    let finished = Utc::now();
                    let result = RunResult {
                        run_id: run_id.clone(),
                        capability_id: plan.capability_id.clone(),
                        operation_index: plan.operation_index,
                        operation_name: plan.operation_name.clone(),
                        provider: plan.provider.clone(),
                        command_preview: format!("resume-skip (existing {})", of.display()),
                        inputs: plan.resolved_inputs.clone(),
                        exit_code: 0,
                        status: "ok".to_string(),
                        stdout: content.clone(),
                        stderr: String::new(),
                        duration_ms: start_instant.elapsed().as_millis() as u64,
                        parsed: normalize::normalize(parser::parse(&plan.parser, &content)),
                        parse_stats: ParseStats {
                            assets: 0,
                            findings: 0,
                            unparsed: 0,
                        },
                        started_at: started.to_rfc3339(),
                        finished_at: finished.to_rfc3339(),
                        stage: "complete".to_string(),
                        failure_reason: String::new(),
                        artifacts: {
                            let mut a = artifacts.clone();
                            a.out_file = of.to_string_lossy().to_string();
                            a
                        },
                        proof_status: "checked".to_string(),
                        proof_line: "resume-skip: existing out_file".to_string(),
                        tenant_id: String::new(),
                        target_id: String::new(),
                        requested_by: String::new(),
                    };
                    let _ = store.write_manifest(&result);
                    emit(
                        &events,
                        RunEvent::Stage {
                            run_id: run_id.clone(),
                            stage: "complete".to_string(),
                            message: "Skipped (resume marker: existing out_file)".to_string(),
                        },
                    );
                    emit(
                        &events,
                        RunEvent::Completed {
                            run_id: run_id.clone(),
                            exit_code: 0,
                            status: "ok".to_string(),
                            duration_ms: result.duration_ms,
                        },
                    );
                    return Ok(result);
                }
            }
        }
    }

    let (binary_path, argv_vec, command_preview_exec) = if plan.runner == "script" {
        if plan.script.trim().is_empty() {
            let resolved = resolve_binary(&plan.binary);
            if let Some(p) =
                resolve_script_binary(&plan.binary).or_else(|| resolve_script_binary(&resolved))
            {
                script_path_written = Some(p.to_string_lossy().to_string());
                if plan.binary.ends_with(".py")
                    || p.extension().and_then(|s| s.to_str()) == Some("py")
                {
                    let av: Vec<String> = std::iter::once(p.to_string_lossy().to_string())
                        .chain(plan.argv.clone())
                        .collect();
                    (
                        PathBuf::from("python3"),
                        av,
                        format!("python3 {} {}", p.display(), plan.argv.join(" ")),
                    )
                } else {
                    let av: Vec<String> = std::iter::once(p.to_string_lossy().to_string())
                        .chain(plan.argv.clone())
                        .collect();
                    (
                        PathBuf::from("bash"),
                        av,
                        format!("bash {} {}", p.display(), plan.argv.join(" ")),
                    )
                }
            } else {
                return Err(E84nError::ExecutionFailed(format!(
                    "Script runner has empty script and unresolved binary: {}",
                    plan.binary
                )));
            }
        } else {
            let script_body = format!("#!/usr/bin/env bash\nset -euo pipefail\n{}\n", plan.script);
            store
                .write_script(&script_body)
                .map_err(|e| E84nError::ExecutionFailed(e.to_string()))?;
            let sp = store.script_path();
            // make executable
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&sp, std::fs::Permissions::from_mode(0o755));
            }
            script_path_written = Some(sp.to_string_lossy().to_string());
            (
                PathBuf::from("bash"),
                vec![
                    "-euo".to_string(),
                    "pipefail".to_string(),
                    sp.to_string_lossy().to_string(),
                ],
                format!("bash -euo pipefail {}", sp.display()),
            )
        }
    } else {
        let resolved = resolve_binary(&plan.binary);
        let (binary_path, argv_vec, command_preview_exec) = if let Some(p) =
            resolve_script_binary(&plan.binary).or_else(|| resolve_script_binary(&resolved))
        {
            if plan.binary.ends_with(".py") {
                (
                    PathBuf::from("python3"),
                    std::iter::once(p.to_string_lossy().to_string())
                        .chain(plan.argv.clone())
                        .collect(),
                    format!("python3 {} {}", p.display(), plan.argv.join(" ")),
                )
            } else {
                (
                    PathBuf::from("bash"),
                    std::iter::once(p.to_string_lossy().to_string())
                        .chain(plan.argv.clone())
                        .collect(),
                    format!("bash {} {}", p.display(), plan.argv.join(" ")),
                )
            }
        } else {
            let bp = match which::which(&plan.binary).or_else(|_| which::which(&resolved)) {
                Ok(p) => p,
                Err(_) => {
                    let msg = format!("Provider missing: {}", plan.binary);
                    emit(
                        &events,
                        RunEvent::Stage {
                            run_id: run_id.clone(),
                            stage: "failed".to_string(),
                            message: msg.clone(),
                        },
                    );
                    return Err(E84nError::ProviderMissing(plan.binary.clone()));
                }
            };
            (bp, plan.argv.clone(), plan.command_preview.clone())
        };
        (binary_path, argv_vec, command_preview_exec)
    };
    tracing::debug!("run {} binary resolved: {}", run_id, binary_path.display());

    emit(
        &events,
        RunEvent::Stage {
            run_id: run_id.clone(),
            stage: "execute".to_string(),
            message: format!("Executing {}", command_preview_exec),
        },
    );

    let mut cmd = Command::new(&binary_path);
    cmd.args(&argv_vec);
    let mut env = env;
    let artifacts_root = crate::artifact::artifacts_root_for_scope(&plan.scope);
    env.entry("ARTIFACTS_DIR".to_string())
        .or_insert(artifacts_root.to_string_lossy().to_string());
    let run_dir_abs = std::fs::canonicalize(&artifacts.run_dir).unwrap_or_else(|_| {
        std::env::current_dir()
            .unwrap_or_else(|_| std::path::PathBuf::from("."))
            .join(&artifacts.run_dir)
    });
    let run_dir_s = run_dir_abs.to_string_lossy().to_string();
    env.insert("E84N_RUN_DIR".to_string(), run_dir_s.clone());
    env.insert("E84N_OUTDIR".to_string(), run_dir_s.clone());
    env.insert("OUTDIR".to_string(), run_dir_s.clone());
    env.insert("DIR".to_string(), run_dir_s.clone());
    env.insert(
        "LOG".to_string(),
        run_dir_abs.join("action.log").to_string_lossy().to_string(),
    );
    env.entry("E84N_CAPABILITY_ID".to_string())
        .or_insert(plan.capability_id.clone());
    env.entry("E84N_OPERATION".to_string())
        .or_insert(plan.operation_name.clone());
    for (k, v) in &plan.resolved_inputs {
        env.entry(k.clone()).or_insert(v.clone());
        env.entry(format!("E84N_INPUT_{}", k.to_uppercase()))
            .or_insert(v.clone());
    }
    let target_val = plan
        .resolved_inputs
        .get("target")
        .or_else(|| plan.resolved_inputs.get("domain"))
        .or_else(|| plan.resolved_inputs.get("url"))
        .or_else(|| plan.resolved_inputs.get("ip"))
        .or_else(|| plan.resolved_inputs.get("host"))
        .or_else(|| plan.resolved_inputs.get("username"))
        .or_else(|| plan.resolved_inputs.get("hash"))
        .cloned();
    if let Some(target) = target_val.clone() {
        env.entry("TARGET".to_string()).or_insert(target.clone());
        // Common script aliases used by phase scripts (CTF/shell snippets expect these).
        env.entry("R".to_string()).or_insert(target.clone());
        env.entry("URL".to_string()).or_insert(target.clone());
        env.entry("DOMAIN".to_string()).or_insert(target.clone());
    }
    if let Some(flag_format) = plan.resolved_inputs.get("flag_format") {
        env.entry("FLAG_FORMAT".to_string())
            .or_insert(flag_format.clone());
        env.entry("FORMAT".to_string())
            .or_insert(flag_format.clone());
    }
    cmd.envs(&env);
    cmd.current_dir(&artifacts.run_dir);
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd.kill_on_drop(true);
    // Run in its own process group so stop/timeout can kill the whole tree
    // (grandchildren like `sleep` would otherwise keep pipes open after kill).
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().map_err(|e| {
        let msg = format!("Failed to start command: {e}");
        emit(
            &events,
            RunEvent::Stage {
                run_id: run_id.clone(),
                stage: "failed".to_string(),
                message: msg.clone(),
            },
        );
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
                emit(
                    &ev_out,
                    RunEvent::Stdout {
                        run_id: run_id_out.clone(),
                        line: line.clone(),
                    },
                );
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
                emit(
                    &ev_err,
                    RunEvent::Stderr {
                        run_id: run_id_err.clone(),
                        line: line.clone(),
                    },
                );
                lines.push(line);
            }
        }
        lines
    });

    let timeout = std::time::Duration::from_secs(plan.timeout_secs.max(1));
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);
    let (exit_code, status_override) = tokio::select! {
        _ = &mut deadline => {
            kill_process_tree(&mut child).await;
            (124, Some("timeout".to_string()))
        }
        _ = async { if let Some(rx) = cancel_rx.as_mut() { rx.await.ok(); } else { std::future::pending::<()>().await; } }, if cancel_rx.is_some() => {
            kill_process_tree(&mut child).await;
            (130, Some("cancelled".to_string()))
        }
        status = child.wait() => {
            match status {
                Ok(s) => (s.code().unwrap_or(-1), None),
                Err(e) => (-1, Some(format!("provider-error:{e}"))),
            }
        }
    };

    let killed_early = matches!(
        status_override.as_deref(),
        Some("timeout") | Some("cancelled")
    );
    let stdout_lines = if killed_early {
        match tokio::time::timeout(std::time::Duration::from_millis(750), out_task).await {
            Ok(Ok(v)) => v,
            _ => Vec::new(),
        }
    } else {
        out_task.await.unwrap_or_default()
    };
    let stderr_lines = if killed_early {
        match tokio::time::timeout(std::time::Duration::from_millis(750), err_task).await {
            Ok(Ok(v)) => v,
            _ => Vec::new(),
        }
    } else {
        err_task.await.unwrap_or_default()
    };
    let stdout_raw = cap_string(&stdout_lines.join("\n"), 64 * 1024 * 1024);
    let stdout = strip_ansi(&stdout_raw);
    let stderr_raw = if let Some(ref s) = status_override {
        if s == "timeout" {
            "Process timed out".to_string()
        } else {
            cap_string(&stderr_lines.join("\n"), 8 * 1024 * 1024)
        }
    } else {
        cap_string(&stderr_lines.join("\n"), 8 * 1024 * 1024)
    };
    let stderr = strip_ansi(&stderr_raw);

    emit(
        &events,
        RunEvent::Stage {
            run_id: run_id.clone(),
            stage: "capture".to_string(),
            message: "Saving raw output".to_string(),
        },
    );
    let _ = store.write_raw(&stdout, &stderr);

    let mut status =
        status_override.unwrap_or_else(|| classify_exit(exit_code, &stdout, &stderr).to_string());
    if status.starts_with("provider-error:") {
        status = "provider-error".to_string();
    }

    emit(
        &events,
        RunEvent::Stage {
            run_id: run_id.clone(),
            stage: "harvest".to_string(),
            message: "Parsing and generating output".to_string(),
        },
    );
    // Post-process output lines (schema 3) + scope enforcement on emitted host-like lines
    let scope_lines = load_scope_lines(&plan.scope);
    let mut processed_lines: Vec<String> = stdout.lines().map(|l| l.to_string()).collect();
    let post_ctx = crate::post::PostContext {
        source: plan.provider.clone(),
        depth: plan.depth.clone(),
        ts: chrono::Utc::now().to_rfc3339(),
        scope: scope_lines.clone(),
        wildcard_ips: load_wildcard_ips(&plan.scope),
        truncate_lines: None,
    };
    if !plan.post.is_empty() {
        processed_lines = crate::post::apply_processors(processed_lines, &plan.post, &post_ctx);
    }
    // Always enforce scope for recon outputs when scope artifact exists (runner-level guard).
    if plan.capability_id.starts_with("recon.") {
        processed_lines = enforce_scope_lines(processed_lines, &scope_lines);
    }
    // Banner/noise stripping before parse/proof on line output
    let mut processed_lines: Vec<String> = processed_lines
        .into_iter()
        .filter(|l| !is_banner_noise_line(l))
        .filter(|l| !is_provider_status_line(l))
        .collect();
    // dedupe while preserving order
    {
        let mut seen = std::collections::BTreeSet::<String>::new();
        processed_lines.retain(|l| {
            let k = l.trim().to_string();
            if k.is_empty() {
                return false;
            }
            seen.insert(k.to_lowercase())
        });
    }
    let processed_stdout = processed_lines.join("\n");
    let parse_target = if !processed_stdout.trim().is_empty() {
        processed_stdout.as_str()
    } else {
        stdout.as_str()
    };
    let mut parsed = normalize::normalize(parser::parse(&plan.parser, parse_target));
    // Fallback extraction for common recon artifacts when parser yields nothing structured.
    if parsed.assets.is_empty() && parsed.findings.is_empty() {
        parsed = normalize::normalize(fallback_extract(parse_target));
    }
    // Reconcile status with actual harvested results before proof/stats.
    if status == "ok" && !parsed.findings.is_empty() {
        status = "findings-present".to_string();
    }
    let meaningful_now = harvest::has_meaningful_output(&processed_stdout, &parsed)
        || harvest::has_meaningful_output(&stdout, &parsed);
    if status == "findings-present" && parsed.findings.is_empty() && parsed.assets.is_empty() {
        let err = format!("{}\n{}", stdout, stderr).to_lowercase();
        let hard = [
            "command not found",
            "permission denied",
            "no such option",
            "unknown flag",
            "unrecognized option",
            "invalid option",
            "fatal",
            "panic",
            "segmentation fault",
        ]
        .iter()
        .any(|k| err.contains(k));
        status = if hard {
            "provider-error".to_string()
        } else {
            "failed".to_string()
        };
    }
    if (status == "ok" || status == "findings-present") && !meaningful_now {
        status = "failed".to_string();
    }
    let parse_stats = ParseStats {
        assets: parsed.assets.len(),
        findings: parsed.findings.len(),
        unparsed: parsed.unparsed_count,
    };
    // write out_file if declared
    let mut out_file_empty_reason: Option<String> = None;
    if !plan.out_file.trim().is_empty() {
        let of = if std::path::Path::new(&plan.out_file).is_absolute() {
            PathBuf::from(&plan.out_file)
        } else {
            std::path::PathBuf::from(&artifacts.run_dir).join(&plan.out_file)
        };
        if let Some(parent) = of.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        // Prefer the action-produced artifact file when it exists (scripts own clean evidence format).
        let existing = std::fs::read_to_string(&of)
            .ok()
            .filter(|s| !s.trim().is_empty() && !s.starts_with("empty_reason:"));
        let content = existing.unwrap_or_else(|| {
            if !processed_stdout.trim().is_empty() {
                processed_stdout.clone()
            } else {
                stdout.clone()
            }
        });
        if content.trim().is_empty() {
            let reason = format!(
                "empty output (no meaningful lines). status={} exit_code={}",
                status, exit_code
            );
            let _ = std::fs::write(&of, format!("empty_reason: {}\n", reason).as_bytes());
            out_file_empty_reason = Some(reason);
        } else {
            let _ = std::fs::write(&of, content.as_bytes());
        }
        // preserve segmented raw evidence alongside run artifacts when present
        let raw_sidecar = PathBuf::from(format!("{}.raw", of.to_string_lossy()));
        if raw_sidecar.exists() {
            let _ = std::fs::copy(
                &raw_sidecar,
                std::path::PathBuf::from(&artifacts.run_dir).join("action.raw.txt"),
            );
        }
        let _ = std::fs::copy(
            &of,
            std::path::PathBuf::from(&artifacts.run_dir).join("action.clean.txt"),
        );
        // publish to artifacts root only when content is meaningful (done later after status reconciliation via a second pass not needed; we gate on non-empty reason here)
        if out_file_empty_reason.is_none() {
            let root = crate::artifact::artifacts_root_for_scope(&plan.scope);
            let _ = std::fs::create_dir_all(&root);
            if let Some(name) = of.file_name() {
                let _ = std::fs::write(root.join(name), std::fs::read(&of).unwrap_or_default());
            }
        }
    }

    let finished = Utc::now();
    let duration_ms = start_instant.elapsed().as_millis() as u64;
    let stage = if status == "failed"
        || status == "provider-error"
        || status == "timeout"
        || status == "not-found"
        || status == "usage"
        || status == "cancelled"
    {
        "failed"
    } else {
        "complete"
    };
    let mut failure_reason = if status == "cancelled" {
        "Run cancelled by user".to_string()
    } else {
        failure_reason_for(&status, exit_code, &stderr, &stdout)
    };
    if failure_reason.trim().is_empty() && stage == "failed" {
        failure_reason = "No meaningful output produced".to_string();
    }

    let meaningful = harvest::has_meaningful_output(&stdout, &parsed);
    // proof evaluation
    let (proof_status, proof_line0) = evaluate_proof(plan, &stdout, &status, meaningful);
    let proof_line = if proof_line0.is_empty() {
        out_file_empty_reason.clone().unwrap_or_default()
    } else {
        proof_line0
    };
    let argv_hash = simple_sha256(&command_preview_exec);
    let stdout_hash = simple_sha256(&stdout);
    let proof_text = format!(
        "status: {}\nmatched: {}\ncommand: {}\nts: {}\nstdout_sha256: {}\nargv_sha256: {}\n",
        proof_status,
        proof_line,
        command_preview_exec,
        finished.to_rfc3339(),
        stdout_hash,
        argv_hash
    );
    let _ = store.write_proof(&proof_text);

    let mut artifacts = artifacts;
    artifacts.script_path = script_path_written.unwrap_or_default();
    artifacts.proof_txt = store.proof_path().to_string_lossy().to_string();
    // resolve out_file relative to run dir if not absolute
    if !plan.out_file.trim().is_empty() {
        let of = if std::path::Path::new(&plan.out_file).is_absolute() {
            PathBuf::from(&plan.out_file)
        } else {
            std::path::PathBuf::from(&artifacts.run_dir).join(&plan.out_file)
        };
        // also support {artifacts} resolved paths
        let of2 = if of.exists() {
            of
        } else {
            PathBuf::from(&plan.out_file)
        };
        artifacts.out_file = of2.to_string_lossy().to_string();
    }

    // do not expose/publish action output artifacts for failed runs
    if stage == "failed" && !plan.out_file.trim().is_empty() {
        let of = if std::path::Path::new(&plan.out_file).is_absolute() {
            PathBuf::from(&plan.out_file)
        } else {
            std::path::PathBuf::from(&artifacts.run_dir).join(&plan.out_file)
        };
        if let Some(name) = of.file_name() {
            let _ = std::fs::remove_file(
                crate::artifact::artifacts_root_for_scope(&plan.scope).join(name),
            );
        }
        // keep run-dir raw evidence, but clear out_file reference from result
        artifacts.out_file.clear();
    }

    let flag_format = plan
        .resolved_inputs
        .get("flag_format")
        .map(|s| s.as_str())
        .filter(|s| !s.trim().is_empty());
    let harvest_source = if stderr.trim().is_empty() {
        stdout.clone()
    } else {
        format!("{}\n{}", stdout, stderr)
    };
    let processed_txt = harvest::build_processed_text_with_format(
        &plan.capability_id,
        &plan.operation_name,
        &plan.provider,
        &command_preview_exec,
        &status,
        exit_code,
        duration_ms,
        &failure_reason,
        &processed_stdout,
        &stderr,
        &parsed,
        flag_format,
    );
    let harvest = harvest::extract_harvest(&harvest_source, flag_format);
    let processed_json = serde_json::json!({
        "run_id": run_id,
        "status": status,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "command_preview": command_preview_exec,
        "argv_sha256": argv_hash,
        "stdout_sha256": stdout_hash,
        "inputs": plan.resolved_inputs,
        "parsed": parsed,
        "parse_stats": parse_stats,
        "harvest": harvest,
        "failure_reason": failure_reason,
        "artifacts": artifacts,
        "meaningful_output": meaningful,
        "proof_status": proof_status,
        "proof_line": proof_line,
    });
    let _ = store.write_processed(&processed_txt, &processed_json);

    emit(
        &events,
        RunEvent::Parsed {
            run_id: run_id.clone(),
            assets: parse_stats.assets,
            findings: parse_stats.findings,
            unparsed: parse_stats.unparsed,
        },
    );
    emit(
        &events,
        RunEvent::Stage {
            run_id: run_id.clone(),
            stage: stage.to_string(),
            message: if stage == "complete" {
                format!("Execution completed ({})", proof_status)
            } else {
                failure_reason.clone()
            },
        },
    );
    emit(
        &events,
        RunEvent::Completed {
            run_id: run_id.clone(),
            exit_code,
            status: status.clone(),
            duration_ms,
        },
    );

    let result = RunResult {
        run_id: run_id.clone(),
        capability_id: plan.capability_id.clone(),
        operation_index: plan.operation_index,
        operation_name: plan.operation_name.clone(),
        provider: plan.provider.clone(),
        command_preview: command_preview_exec,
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
        proof_status: proof_status.to_string(),
        proof_line: proof_line.to_string(),
        tenant_id: String::new(),
        target_id: String::new(),
        requested_by: String::new(),
    };
    let _ = store.write_manifest(&result);
    Ok(result)
}

fn evaluate_proof(
    plan: &crate::model::ExecutionPlan,
    stdout: &str,
    status: &str,
    meaningful: bool,
) -> (&'static str, String) {
    if !is_success_status(status) {
        return ("failed", String::new());
    }
    if !plan.success_regex.trim().is_empty() {
        if let Ok(re) = regex::Regex::new(&plan.success_regex) {
            if let Some(m) = re.find(stdout) {
                return ("proven", m.as_str().chars().take(200).collect());
            }
        }
        if !plan.failure_regex.trim().is_empty() {
            if let Ok(re) = regex::Regex::new(&plan.failure_regex) {
                if re.is_match(stdout) {
                    return ("failed", "failure_regex matched".to_string());
                }
            }
        }
        return if meaningful {
            ("checked", String::new())
        } else {
            ("empty", String::new())
        };
    }
    if !plan.failure_regex.trim().is_empty() {
        if let Ok(re) = regex::Regex::new(&plan.failure_regex) {
            if re.is_match(stdout) {
                return ("failed", "failure_regex matched".to_string());
            }
        }
    }
    if meaningful {
        ("checked", String::new())
    } else {
        ("empty", String::new())
    }
}
fn is_success_status(status: &str) -> bool {
    matches!(status, "ok" | "findings-present")
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if let Some(&'[') = chars.peek() {
                chars.next();
                while let Some(&nc) = chars.peek() {
                    chars.next();
                    if nc.is_ascii_alphabetic() {
                        break;
                    }
                }
                continue;
            }
        }
        out.push(c);
    }
    out
}

fn is_banner_noise_line(line: &str) -> bool {
    let l = line.trim();
    if l.is_empty() {
        return false;
    }
    let ll = l.to_lowercase();
    // common noisy banners/progress lines
    ll.starts_with("[inf]") && ll.contains("loading")
        || ll.starts_with("____")
        || ll.starts_with("/ _")
        || ll.contains("projectdiscovery.io")
        || ll.starts_with("usage:")
        || ll.starts_with("	-h, --help")
        || (ll.starts_with("[") && ll.contains("%") && ll.contains("]"))
}

fn load_scope_lines(scope: &str) -> Vec<String> {
    let p = crate::artifact::artifacts_root_for_scope(scope).join("scope.txt");
    std::fs::read_to_string(p)
        .unwrap_or_default()
        .lines()
        .map(|l| l.trim().to_lowercase())
        .filter(|l| !l.is_empty())
        .collect()
}
fn load_wildcard_ips(scope: &str) -> Vec<String> {
    let p = crate::artifact::artifacts_root_for_scope(scope).join("wildcard_ips.txt");
    std::fs::read_to_string(p)
        .unwrap_or_default()
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

fn enforce_scope_lines(lines: Vec<String>, scope: &[String]) -> Vec<String> {
    if scope.is_empty() {
        return lines;
    }
    lines
        .into_iter()
        .filter(|l| {
            let s = l.trim();
            let sl = s.to_lowercase();
            if sl.is_empty() {
                return false;
            }
            // keep structured/non-host lines
            if sl.starts_with('{')
                || sl.starts_with('[')
                || sl.starts_with("empty_reason:")
                || sl.contains(' ')
            {
                return true;
            }
            // URL/host-like token: enforce scope
            let host = sl
                .replace("https://", "")
                .replace("http://", "")
                .split('/')
                .next()
                .unwrap_or("")
                .split(':')
                .next()
                .unwrap_or("")
                .to_string();
            let looks_host = host.contains('.') || host == "localhost";
            if !looks_host {
                return true;
            }
            scope
                .iter()
                .any(|d| host == *d || host.ends_with(&format!(".{}", d)))
        })
        .collect()
}

fn failure_reason_for(status: &str, exit_code: i32, stderr: &str, stdout: &str) -> String {
    if is_success_status(status) {
        return String::new();
    }
    let line = stderr
        .lines()
        .find(|l| !l.trim().is_empty())
        .or_else(|| stdout.lines().find(|l| !l.trim().is_empty()))
        .unwrap_or("");
    match status {
        "timeout" => {
            "Command timed out before it finished. Increase timeout or narrow the target/input."
                .to_string()
        }
        "not-found" | "provider-error" if exit_code == 127 => {
            "Provider command was not found. Install the provider or fix the command mapping."
                .to_string()
        }
        "usage" => format!(
            "Command exited with usage/argument error. Check flags/options. {}",
            line
        )
        .trim()
        .to_string(),
        "provider-error" => {
            let lower = format!("{}\n{}", stderr, stdout).to_lowercase();
            if lower.contains("no such option")
                || lower.contains("unknown flag")
                || lower.contains("unrecognized")
                || lower.contains("invalid option")
            {
                format!(
                    "Command flags/options are not valid for this provider. {}",
                    line
                )
                .trim()
                .to_string()
            } else if lower.contains("permission denied") {
                format!("Permission denied while executing command. {}", line)
                    .trim()
                    .to_string()
            } else if lower.contains("not found") {
                format!("Provider or required dependency was not found. {}", line)
                    .trim()
                    .to_string()
            } else {
                format!("Command failed during execution. {}", line)
                    .trim()
                    .to_string()
            }
        }
        _ => format!("Command failed during execution. {}", line)
            .trim()
            .to_string(),
    }
}

fn is_provider_status_line(line: &str) -> bool {
    let t = line.trim();
    if !(t.starts_with('[') && t.contains(']')) {
        return false;
    }
    t.contains("] running:")
        || t.ends_with("] OK")
        || t.contains("] FAILED")
        || t.contains("] SKIP")
        || t.contains("] provider-error")
}

fn fallback_extract(raw: &str) -> crate::model::ParseOutcome {
    let mut out = crate::model::ParseOutcome::default();
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let url_re = regex::Regex::new(r#"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+"#).ok();
    let host_port_re =
        regex::Regex::new(r"\b([a-zA-Z0-9.-]+\.[a-zA-Z]{2,}|\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})\b")
            .ok();
    let email_re = regex::Regex::new(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b").ok();
    let ip_re = regex::Regex::new(r"\b\d{1,3}(?:\.\d{1,3}){3}\b").ok();
    let domain_re =
        regex::Regex::new(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b").ok();
    let secret_re = regex::Regex::new(r"(?i)(AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN (?:RSA|EC|OPENSSH) PRIVATE KEY-----)").ok();
    let kv_pass_re =
        regex::Regex::new(r"(?i)(pass(word)?|pwd|secret|token|api[_-]?key)\s*[:=]\s*([^\s,;]+)")
            .ok();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || is_provider_status_line(t) || is_banner_noise_line(t) {
            continue;
        }
        let lower = t.to_lowercase();

        if let Some(re) = &url_re {
            for m in re.find_iter(t) {
                let u = m
                    .as_str()
                    .trim_end_matches([')', ']', '"', '\'', ','])
                    .to_string();
                let key = format!("url:{}", u.to_lowercase());
                if !seen.insert(key) {
                    continue;
                }
                let mut attrs: std::collections::BTreeMap<String, serde_json::Value> =
                    std::collections::BTreeMap::new();
                let no_scheme = u.replace("https://", "").replace("http://", "");
                let host = no_scheme
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .split(':')
                    .next()
                    .unwrap_or("")
                    .to_string();
                if !host.is_empty() {
                    attrs.insert("host".into(), serde_json::Value::String(host));
                }
                let scheme = if u.starts_with("https://") {
                    "https"
                } else {
                    "http"
                };
                attrs.insert(
                    "scheme".into(),
                    serde_json::Value::String(scheme.to_string()),
                );
                attrs.insert(
                    "source".into(),
                    serde_json::Value::String("fallback".into()),
                );
                out.assets.push(crate::model::ParsedAsset {
                    kind: "url".to_string(),
                    key: u,
                    attrs,
                });
            }
        }
        if let Some(re) = &host_port_re {
            for cap in re.captures_iter(t) {
                let host = cap.get(1).map(|m| m.as_str()).unwrap_or("").to_string();
                let port = cap.get(2).map(|m| m.as_str()).unwrap_or("").to_string();
                if host.is_empty() || port.is_empty() {
                    continue;
                }
                let v = format!("{}:{}", host, port);
                let key = format!("port:{}", v.to_lowercase());
                if !seen.insert(key) {
                    continue;
                }
                let mut attrs: std::collections::BTreeMap<String, serde_json::Value> =
                    std::collections::BTreeMap::new();
                attrs.insert("host".into(), serde_json::Value::String(host));
                attrs.insert("port".into(), serde_json::Value::String(port));
                attrs.insert(
                    "source".into(),
                    serde_json::Value::String("fallback".into()),
                );
                out.assets.push(crate::model::ParsedAsset {
                    kind: "port".to_string(),
                    key: v,
                    attrs,
                });
            }
        }
        if let Some(re) = &email_re {
            for m in re.find_iter(t) {
                let v = m.as_str().to_string();
                let key = format!("email:{}", v.to_lowercase());
                if !seen.insert(key) {
                    continue;
                }
                let mut attrs: std::collections::BTreeMap<String, serde_json::Value> =
                    std::collections::BTreeMap::new();
                attrs.insert(
                    "source".into(),
                    serde_json::Value::String("fallback".into()),
                );
                out.assets.push(crate::model::ParsedAsset {
                    kind: "email".to_string(),
                    key: v,
                    attrs,
                });
            }
        }
        if let Some(re) = &ip_re {
            for m in re.find_iter(t) {
                let v = m.as_str().to_string();
                let key = format!("ip:{}", v.to_lowercase());
                if !seen.insert(key) {
                    continue;
                }
                let mut attrs: std::collections::BTreeMap<String, serde_json::Value> =
                    std::collections::BTreeMap::new();
                attrs.insert(
                    "source".into(),
                    serde_json::Value::String("fallback".into()),
                );
                out.assets.push(crate::model::ParsedAsset {
                    kind: "ip".to_string(),
                    key: v,
                    attrs,
                });
            }
        }
        if let Some(re) = &domain_re {
            if !lower.contains("://") && !lower.contains('/') {
                for m in re.find_iter(t) {
                    let d = m.as_str().to_lowercase();
                    if d.chars().all(|c| c.is_ascii_digit() || c == '.') {
                        continue;
                    }
                    let key = format!("subdomain:{}", d);
                    if !seen.insert(key) {
                        continue;
                    }
                    let mut attrs: std::collections::BTreeMap<String, serde_json::Value> =
                        std::collections::BTreeMap::new();
                    attrs.insert(
                        "source".into(),
                        serde_json::Value::String("fallback".into()),
                    );
                    out.assets.push(crate::model::ParsedAsset {
                        kind: "subdomain".to_string(),
                        key: d,
                        attrs,
                    });
                }
            }
        }
        if let Some(re) = &secret_re {
            for cap in re.captures_iter(t) {
                let s = cap
                    .get(1)
                    .map(|m| m.as_str())
                    .unwrap_or("secret")
                    .to_string();
                let mut attrs: std::collections::BTreeMap<String, serde_json::Value> =
                    std::collections::BTreeMap::new();
                attrs.insert("matched".into(), serde_json::Value::String(s));
                attrs.insert(
                    "line".into(),
                    serde_json::Value::String(t.chars().take(300).collect()),
                );
                out.findings.push(crate::model::ParsedFinding {
                    title: "Potential secret".to_string(),
                    severity: "high".to_string(),
                    confidence: 0.8,
                    detail: t.chars().take(300).collect(),
                    mitre: vec![],
                    category: "secret".to_string(),
                    references: vec![],
                    evidence: t.chars().take(300).collect(),
                    asset_ref: String::new(),
                    attrs,
                });
            }
        }
        if let Some(re) = &kv_pass_re {
            if re.is_match(t) {
                let mut attrs: std::collections::BTreeMap<String, serde_json::Value> =
                    std::collections::BTreeMap::new();
                attrs.insert(
                    "line".into(),
                    serde_json::Value::String(t.chars().take(300).collect()),
                );
                out.findings.push(crate::model::ParsedFinding {
                    title: "Potential credential material".to_string(),
                    severity: "high".to_string(),
                    confidence: 0.75,
                    detail: t.chars().take(300).collect(),
                    mitre: vec![],
                    category: "credential".to_string(),
                    references: vec![],
                    evidence: t.chars().take(300).collect(),
                    asset_ref: String::new(),
                    attrs,
                });
            }
        }
    }
    out
}

fn simple_sha256(s: &str) -> String {
    // lightweight non-crypto hash fallback for manifest/proof traceability in constrained env
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    s.hash(&mut h);
    format!("fnv-like-{:016x}", h.finish())
}

fn resolve_script_binary(name: &str) -> Option<std::path::PathBuf> {
    let is_script = name.ends_with(".py")
        || name.ends_with(".sh")
        || name.ends_with(".rb")
        || name.ends_with(".pl")
        || name.contains('/');
    if !is_script {
        return None;
    }
    let candidates = [
        std::env::var("E84N_SCRIPTS_DIR").unwrap_or_else(|_| "./scripts".to_string()),
        "../scripts".to_string(),
        "./scripts".to_string(),
        "scripts".to_string(),
        "/app/scripts".to_string(),
    ];
    for base in candidates {
        let p = std::path::PathBuf::from(&base).join(name);
        if p.exists() {
            return Some(std::fs::canonicalize(&p).unwrap_or(p));
        }
    }
    // also try as absolute/relative path directly
    let p = std::path::PathBuf::from(name);
    if p.exists() {
        return Some(std::fs::canonicalize(&p).unwrap_or(p));
    }
    None
}

fn resolve_binary(name: &str) -> String {
    match name {
        "httpx-pd" => "httpx".to_string(),
        _ => name.to_string(),
    }
}
fn cap_string(s: &str, max: usize) -> String {
    if s.len() > max {
        s[..max].to_string()
    } else {
        s.to_string()
    }
}

async fn kill_process_tree(child: &mut tokio::process::Child) {
    // Kill the entire process group first (child was started with process_group(0)
    // on unix), so grandchildren cannot outlive the kill and hold pipes open.
    #[cfg(unix)]
    {
        if let Some(pid) = child.id() {
            let _ = std::process::Command::new("kill")
                .args(["-9", &format!("-{}", pid)])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    let _ = child.kill().await;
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
            let looks_error = [
                "[ftl]",
                "could not run",
                "fatal",
                "panic",
                "no templates provided",
                "permission denied",
                "invalid",
                "error:",
                "err:",
                "no such option",
                "unknown flag",
                "unrecognized option",
                "command not found",
            ]
            .iter()
            .any(|k| err.contains(k));
            let has_output = !stdout.trim().is_empty();
            if looks_error && !has_output {
                "provider-error"
            } else {
                "findings-present"
            }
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
            id: "test.echo".into(),
            phase: "recon".into(),
            label: "ECHO".into(),
            summary: "".into(),
            risk: "R0".into(),
            noise: "silent".into(),
            mitre: vec![],
            platforms: vec![],
            privileges: vec![],
            network: false,
            parser: "lines".into(),
            timeout: 30,
            opsec_safe: true,
            schema: 2,
            requires_artifacts: vec![],
            provides: vec![],
            inputs: vec![InputSpec {
                key: "value".into(),
                input_type: "text".into(),
                required: true,
                default: "".into(),
                help: "".into(),
            }],
            operations: vec![OperationSpec {
                index: 0,
                name: "Echo".into(),
                binary: "echo".into(),
                args: vec!["https://example.com".into(), "{value}".into()],
                output: "lines".into(),
                network: false,
                probe: false,
                stage: 1,
                timeout: 30,
                inputs: vec![],
                runner: "argv".into(),
                script: String::new(),
                out_file: String::new(),
                post: vec![],
                post_inputs: vec![],
                success_regex: String::new(),
                failure_regex: String::new(),
                timeout_class: String::new(),
                idempotent: true,
                depth: String::new(),
                requires_artifacts: vec![],
                provides: vec![],
                artifact_schema: String::new(),
                noise: String::new(),
            }],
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
    #[tokio::test]
    async fn cancel_stops_running_script() {
        let tmp =
            std::env::temp_dir().join(format!("84n-cancel-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::env::set_var("E84N_DATA_DIR", &tmp);
        let cap = CapabilityDetail {
            id: "recon.cancel-test".into(),
            phase: "recon".into(),
            label: "CANCEL".into(),
            summary: "".into(),
            risk: "R0".into(),
            noise: "silent".into(),
            mitre: vec![],
            platforms: vec![],
            privileges: vec![],
            network: false,
            parser: "lines".into(),
            timeout: 60,
            opsec_safe: true,
            schema: 3,
            requires_artifacts: vec![],
            provides: vec![],
            inputs: vec![InputSpec {
                key: "target".into(),
                input_type: "text".into(),
                required: true,
                default: "".into(),
                help: "".into(),
            }],
            operations: vec![OperationSpec {
                index: 0,
                name: "Sleep".into(),
                binary: "bash".into(),
                args: vec![],
                output: "lines".into(),
                network: false,
                probe: false,
                stage: 1,
                timeout: 60,
                inputs: vec![],
                runner: "script".into(),
                script: "echo started; sleep 30".into(),
                out_file: String::new(),
                post: vec![],
                post_inputs: vec![],
                success_regex: ".+".into(),
                failure_regex: String::new(),
                timeout_class: "normal".into(),
                idempotent: true,
                depth: "passive".into(),
                requires_artifacts: vec![],
                provides: vec![],
                artifact_schema: String::new(),
                noise: "silent".into(),
            }],
        };
        let mut inputs = BTreeMap::new();
        inputs.insert("target".into(), "EXAMPLE.COM".into());
        let plan = dispatch::plan_operation(&cap, 0, &inputs).unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let started = std::time::Instant::now();
        let handle = tokio::spawn(async move {
            run_plan_with_events_cancel(
                &plan,
                None,
                None,
                std::collections::BTreeMap::new(),
                Some(rx),
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        tx.send(()).unwrap();
        let result = handle.await.unwrap().unwrap();
        assert_eq!(result.status, "cancelled");
        assert_eq!(result.stage, "failed");
        assert!(result.failure_reason.contains("cancelled"));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "cancel must stop quickly, took {:?}",
            started.elapsed()
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn script_mode_writes_out_file_and_proof() {
        let tmp = std::env::temp_dir().join(format!("84n-test-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::env::set_var("E84N_DATA_DIR", &tmp);
        let cap = CapabilityDetail {
            id: "recon.scope-test".into(),
            phase: "recon".into(),
            label: "SCOPE".into(),
            summary: "".into(),
            risk: "R0".into(),
            noise: "silent".into(),
            mitre: vec![],
            platforms: vec![],
            privileges: vec![],
            network: false,
            parser: "lines".into(),
            timeout: 30,
            opsec_safe: true,
            schema: 3,
            requires_artifacts: vec![],
            provides: vec!["artifact:scope.txt".into()],
            inputs: vec![InputSpec {
                key: "target".into(),
                input_type: "text".into(),
                required: true,
                default: "".into(),
                help: "".into(),
            }],
            operations: vec![OperationSpec {
                index: 0,
                name: "Normalize".into(),
                binary: "bash".into(),
                args: vec![],
                output: "lines".into(),
                network: false,
                probe: false,
                stage: 1,
                timeout: 30,
                inputs: vec![],
                runner: "script".into(),
                script: "echo {target} | tr '[:upper:]' '[:lower:]' | tee {artifacts}/scope.txt"
                    .into(),
                out_file: "{artifacts}/scope.txt".into(),
                post: vec!["sort_unique".into()],
                post_inputs: vec![],
                success_regex: ".+".into(),
                failure_regex: String::new(),
                timeout_class: "short".into(),
                idempotent: true,
                depth: "passive".into(),
                requires_artifacts: vec![],
                provides: vec!["artifact:scope.txt".into()],
                artifact_schema: String::new(),
                noise: "silent".into(),
            }],
        };
        let mut inputs = BTreeMap::new();
        inputs.insert("target".into(), "EXAMPLE.COM".into());
        let plan = crate::dispatch::plan_operation(&cap, 0, &inputs)
            .unwrap_or_else(|e| panic!("plan failed: {e}"));
        let result = run_plan(&plan).await.unwrap();
        assert!(result.status == "ok" || result.status == "findings-present");
        assert_eq!(result.proof_status, "proven");
        assert!(std::path::Path::new(&result.artifacts.out_file).exists());
        let content = std::fs::read_to_string(&result.artifacts.out_file).unwrap();
        assert!(content.contains("example.com"));
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
