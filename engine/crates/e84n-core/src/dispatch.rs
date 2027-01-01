use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::artifact;
use crate::error::{E84nError, Result};
use crate::model::{CapabilityDetail, ExecutionPlan};

pub fn plan_operation(
    cap: &CapabilityDetail,
    operation_index: usize,
    inputs: &BTreeMap<String, String>,
) -> Result<ExecutionPlan> {
    plan_operation_with_scope(cap, operation_index, inputs, "")
}

pub fn plan_operation_with_scope(
    cap: &CapabilityDetail,
    operation_index: usize,
    inputs: &BTreeMap<String, String>,
    scope: &str,
) -> Result<ExecutionPlan> {
    let op = cap
        .operations
        .iter()
        .find(|o| o.index == operation_index)
        .ok_or_else(|| E84nError::OperationNotFound {
            capability: cap.id.clone(),
            index: operation_index,
        })?;

    let mut merged_inputs: Vec<crate::model::InputSpec> = cap.inputs.clone();
    for oi in &op.inputs {
        if let Some(existing) = merged_inputs.iter_mut().find(|x| x.key == oi.key) {
            *existing = oi.clone();
        } else {
            merged_inputs.push(oi.clone());
        }
    }

    let mut resolved_inputs = BTreeMap::new();
    for spec in &merged_inputs {
        let value = inputs
            .get(&spec.key)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .or_else(|| resolve_input_alias(&spec.key, inputs))
            .or_else(|| {
                if spec.default.is_empty() {
                    None
                } else {
                    Some(spec.default.clone())
                }
            });

        match value {
            Some(v) => {
                resolved_inputs.insert(spec.key.clone(), v);
            }
            None if spec.required => {
                return Err(E84nError::InputValidation(format!(
                    "missing required input: {}",
                    spec.key
                )));
            }
            None => {}
        }
    }
    // keep original provided keys too (used by script env/templating fallbacks)
    for (k, v) in inputs {
        let vv = v.trim();
        if !vv.is_empty() && !resolved_inputs.contains_key(k) {
            resolved_inputs.insert(k.clone(), vv.to_string());
        }
    }
    // Ensure common canonical keys exist so script args like {target} resolve even when
    // the manifest names the input differently (domain/url/ip/hash/username/etc).
    if !resolved_inputs.contains_key("target") {
        if let Some(v) = resolve_input_alias("target", &resolved_inputs) {
            resolved_inputs.insert("target".to_string(), v);
        }
    }
    // Symmetric fill: if target exists, also expose it under common missing alias keys
    // only when those keys are referenced later? No - cheap and safe to leave as-is.

    let artifacts_dir = artifact::artifacts_root_for_scope(scope)
        .to_string_lossy()
        .to_string();

    let mut argv = Vec::with_capacity(op.args.len());
    for arg in &op.args {
        let mut resolved = arg.clone();
        for (k, v) in &resolved_inputs {
            resolved = resolved.replace(&format!("{{{}}}", k), v);
        }
        resolved = resolved.replace("{artifacts}", &artifacts_dir);
        resolved = resolve_wordlist_token(&resolved)?;
        resolved = resolve_script_token(&resolved);
        if resolved.contains('{') && resolved.contains('}') {
            // leave unresolved marker detection simple
            if let Some(token) = extract_unresolved(&resolved) {
                return Err(E84nError::PlaceholderUnresolved(token));
            }
        }
        argv.push(resolved);
    }

    let command_preview = build_preview(&op.binary, &argv);

    // Artifact gate: required artifacts must exist before planning.
    let required_artifacts = if op.requires_artifacts.is_empty() {
        cap.requires_artifacts.clone()
    } else {
        op.requires_artifacts.clone()
    };
    if let Err(msg) = artifact::check_required_artifacts_scoped(&required_artifacts, scope) {
        return Err(E84nError::InputValidation(msg));
    }

    let timeout_secs = resolve_timeout_secs(cap.timeout, op.timeout, &op.timeout_class);
    let mut script = op.script.clone();
    for (k, v) in &resolved_inputs {
        script = script.replace(&format!("{{{}}}", k), v);
    }
    script = script.replace("{artifacts}", &artifacts_dir);
    script = resolve_wordlist_token(&script)?;
    let mut out_file = op.out_file.clone();
    for (k, v) in &resolved_inputs {
        out_file = out_file.replace(&format!("{{{}}}", k), v);
    }
    out_file = out_file.replace("{artifacts}", &artifacts_dir);
    out_file = resolve_wordlist_token(&out_file)?;
    Ok(ExecutionPlan {
        capability_id: cap.id.clone(),
        operation_index: op.index,
        operation_name: op.name.clone(),
        provider: op.binary.clone(),
        binary: op.binary.clone(),
        argv,
        command_preview,
        timeout_secs,
        parser: if op.output == "json" {
            "json".to_string()
        } else {
            cap.parser.clone()
        },
        resolved_inputs,
        scope: scope.to_string(),
        runner: if op.runner.is_empty() {
            "argv".to_string()
        } else {
            op.runner.clone()
        },
        script,
        out_file,
        post: op.post.clone(),
        post_inputs: op.post_inputs.clone(),
        success_regex: op.success_regex.clone(),
        failure_regex: op.failure_regex.clone(),
        timeout_class: op.timeout_class.clone(),
        idempotent: op.idempotent,
        depth: op.depth.clone(),
        requires_artifacts: if op.requires_artifacts.is_empty() {
            cap.requires_artifacts.clone()
        } else {
            op.requires_artifacts.clone()
        },
        provides: if op.provides.is_empty() {
            cap.provides.clone()
        } else {
            op.provides.clone()
        },
        artifact_schema: op.artifact_schema.clone(),
        noise: if op.noise.is_empty() {
            cap.noise.clone()
        } else {
            op.noise.clone()
        },
    })
}

fn resolve_script_token(value: &str) -> String {
    // Normalize phase script paths like "phases/recon/recon.py" to an absolute/existing path.
    if value.contains('{') {
        return value.to_string();
    }
    let is_script = value.ends_with(".py")
        || value.ends_with(".sh")
        || value.ends_with(".rb")
        || value.ends_with(".pl");
    if !is_script {
        return value.to_string();
    }

    let raw = std::path::PathBuf::from(value);
    if raw.is_absolute() && raw.exists() {
        return value.to_string();
    }

    let scripts_dir = std::env::var("E84N_SCRIPTS_DIR").unwrap_or_else(|_| "./scripts".to_string());
    let phases_dir =
        std::env::var("E84N_PHASES_DIR").unwrap_or_else(|_| "./scripts/phases".to_string());
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();

    // as-is relative to common roots
    for base in [&scripts_dir, "./scripts", "scripts", "/app/scripts", "."] {
        candidates.push(std::path::PathBuf::from(base).join(&raw));
    }
    // map "phases/<...>" under scripts dir or directly under phases dir
    let s = value.trim_start_matches("./");
    if let Some(rest) = s.strip_prefix("phases/") {
        candidates.push(
            std::path::PathBuf::from(&scripts_dir)
                .join("phases")
                .join(rest),
        );
        candidates.push(std::path::PathBuf::from(&phases_dir).join(rest));
        candidates.push(std::path::PathBuf::from("/app/scripts/phases").join(rest));
    } else {
        // bare filename / relative name: also try under phases dir
        candidates.push(std::path::PathBuf::from(&phases_dir).join(&raw));
    }

    for pth in candidates {
        if pth.exists() {
            return std::fs::canonicalize(&pth)
                .unwrap_or(pth)
                .to_string_lossy()
                .to_string();
        }
    }
    value.to_string()
}

fn resolve_wordlist_token(value: &str) -> Result<String> {
    if !value.contains("{wl:") {
        return Ok(value.to_string());
    }
    let mut out = value.to_string();
    let base =
        std::env::var("E84N_WORDLISTS_DIR").unwrap_or_else(|_| "./data/wordlists".to_string());
    while let Some(start) = out.find("{wl:") {
        let end = out[start..]
            .find('}')
            .map(|i| start + i)
            .ok_or_else(|| E84nError::PlaceholderUnresolved("{wl:...}".to_string()))?;
        let token = &out[start + 4..end];
        if token.is_empty() || token.contains("..") || token.starts_with('/') {
            return Err(E84nError::WordlistMissing(token.to_string()));
        }
        let path = PathBuf::from(&base).join(token);
        if !path.exists() {
            return Err(E84nError::WordlistMissing(token.to_string()));
        }
        out.replace_range(start..=end, &path.to_string_lossy());
    }
    Ok(out)
}

fn extract_unresolved(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            // ignore shell expansions like ${VAR...} (dollar before brace)
            if i > 0 && bytes[i - 1] == b'$' {
                i += 1;
                continue;
            }
            // ignore curl format strings like %{http_code} (percent before brace)
            if i > 0 && bytes[i - 1] == b'%' {
                i += 1;
                continue;
            }
            if let Some(rel) = s[i..].find('}') {
                let end = i + rel;
                let token = &s[i + 1..end];
                let is_simple = !token.is_empty()
                    && token.chars().all(|c| {
                        c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' || c == ':'
                    });
                if is_simple {
                    // common non-input placeholders used in shell scripts/commands; not dispatch inputs
                    if token == "artifacts" || token == "wl" || token == "tmp" {
                        i = end + 1;
                        continue;
                    }
                    return Some(s[i..=end].to_string());
                }
                // skip non-placeholder brace blocks (shell expansions/json/etc)
                i = end + 1;
                continue;
            }
        }
        i += 1;
    }
    None
}

fn resolve_input_alias(key: &str, inputs: &BTreeMap<String, String>) -> Option<String> {
    let aliases: &[&str] = match key {
        "target" => &["domain", "url", "ip", "host", "cidr", "username", "email"],
        "domain" => &["target", "host"],
        "url" => &["target"],
        "ip" => &["target", "host"],
        "host" => &["target", "domain", "ip"],
        "username" => &["target"],
        "hash" => &["target"],
        _ => &[],
    };
    for a in aliases {
        if let Some(v) = inputs.get(*a) {
            let vv = v.trim();
            if !vv.is_empty() {
                return Some(vv.to_string());
            }
        }
    }
    // generic fallback: if only one input was provided, use it
    if inputs.len() == 1 {
        if let Some((_, v)) = inputs.iter().next() {
            let vv = v.trim();
            if !vv.is_empty() {
                return Some(vv.to_string());
            }
        }
    }
    None
}

fn build_preview(binary: &str, argv: &[String]) -> String {
    let mut parts = Vec::with_capacity(argv.len() + 1);
    parts.push(binary.to_string());
    parts.extend(argv.iter().cloned());
    parts.join(" ")
}

fn resolve_timeout_secs(cap_timeout: u64, op_timeout: u64, timeout_class: &str) -> u64 {
    if op_timeout > 0 {
        return op_timeout;
    }
    match timeout_class.trim().to_lowercase().as_str() {
        "short" => 120,
        "normal" => 900,
        "long" => 7200,
        "crawl" => 1800,
        _ => {
            if cap_timeout > 0 {
                cap_timeout
            } else {
                900
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CapabilityDetail, InputSpec, OperationSpec};

    fn cap() -> CapabilityDetail {
        CapabilityDetail {
            id: "recon.test".into(),
            phase: "recon".into(),
            label: "TEST".into(),
            summary: "".into(),
            risk: "R0".into(),
            noise: "silent".into(),
            mitre: vec![],
            platforms: vec![],
            privileges: vec![],
            network: true,
            parser: "lines".into(),
            timeout: 60,
            opsec_safe: true,
            schema: 2,
            requires_artifacts: vec![],
            provides: vec![],
            inputs: vec![InputSpec {
                key: "domain".into(),
                input_type: "domain".into(),
                required: true,
                default: "".into(),
                help: "".into(),
            }],
            operations: vec![OperationSpec {
                index: 0,
                name: "Run".into(),
                binary: "echo".into(),
                args: vec!["{domain}".into()],
                output: "lines".into(),
                network: true,
                probe: false,
                stage: 1,
                timeout: 0,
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
        }
    }

    #[test]
    fn plans_operation() {
        let mut inputs = BTreeMap::new();
        inputs.insert("domain".into(), "example.com".into());
        let plan = plan_operation(&cap(), 0, &inputs).unwrap();
        assert_eq!(plan.argv, vec!["example.com"]);
        assert_eq!(plan.binary, "echo");
        assert_eq!(plan.runner, "argv");
        assert_eq!(plan.timeout_secs, 60);
    }

    #[test]
    fn missing_required_input_fails() {
        let inputs = BTreeMap::new();
        let err = plan_operation(&cap(), 0, &inputs).unwrap_err();
        assert!(err.to_string().contains("missing required input"));
    }
}
