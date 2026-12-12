#!/usr/bin/env bash
# Capability: recon.cloud-storage
# Actions: bucket_enum, permission_audit
set -euo pipefail
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
OUT_DIR="${ARTIFACTS_DIR}/recon_cloud-storage"
mkdir -p "${OUT_DIR}"
run_provider() {
  local name="$1" clean="$2"; shift 2
  local raw="${clean}.raw"
  local cmd="$*"
  local tmp; tmp=$(mktemp)
  echo "[${name}] running" >&2
  {
    echo "### PROVIDER: ${name}"
    echo "### CMD: ${cmd}"
  } >> "$raw"
  set +e
  bash -lc "$cmd" >"$tmp" 2>"${tmp}.err"
  local ec=$?
  set -e
  if [[ -s "$tmp" ]]; then
    cat "$tmp" >> "$raw"
    cat "$tmp" >> "$clean"
  fi
  if [[ -s "${tmp}.err" ]]; then
    cat "${tmp}.err" >> "${raw}.stderr"
  fi
  echo >> "$raw"
  echo "### END PROVIDER: ${name} (exit=${ec})" >> "$raw"
  echo >> "$raw"
  if [[ $ec -eq 0 ]]; then
    echo "[${name}] OK" >&2
  else
    echo "[${name}] FAILED (exit ${ec})" >&2
    echo "${name}" >> "${clean}.provider_failures"
  fi
  rm -f "$tmp" "${tmp}.err"
  return 0
}


permission_audit() {
  local target; target=$(arg1 "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/permission_audit.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider aws_s3_ls "$out" "aws s3 ls 's3://${target}' --no-sign-request 2>/dev/null || true"
  run_provider gsutil_ls "$out" "gsutil ls 'gs://${target}' 2>/dev/null || true"
  run_provider curl_bucket "$out" "curl -sI --max-time 10 'https://${target}.s3.amazonaws.com' 2>/dev/null || true"
  cat "$out"; [[ -s "$out" ]]
}
bucket_enum() {
  local target; target=$(target_arg "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/bucket_enum.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider cloud_enum "$out" "cloud_enum -k '${target}' -qs 2>/dev/null | head -300 || true"
  run_provider s3scanner "$out" "s3scanner scan --bucket '${target}' 2>/dev/null || true"
  run_provider aws_s3 "$out" "aws s3 ls 's3://${target}' --no-sign-request 2>/dev/null | head -100 || true"
  cp "$out" "${ARTIFACTS_DIR}/buckets.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}
ACTION="${1:-}"; case "$ACTION" in bucket_enum) shift; bucket_enum "$@";; permission_audit) shift; permission_audit "$@";; *) echo "Usage: $0 {bucket_enum|permission_audit} [target]" >&2; exit 1;; esac
