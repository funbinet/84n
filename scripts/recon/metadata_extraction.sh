#!/usr/bin/env bash
# Capability: recon.metadata-extraction
# Actions: extract_metadata, document_recon
set -euo pipefail
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
OUT_DIR="${ARTIFACTS_DIR}/recon_metadata-extraction"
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

domain_arg() {
  local d="${1:-${TARGET:-}}"
  if [[ -z "$d" && -s "${SCOPE_FILE:-${ARTIFACTS_DIR:-/data/artifacts}/scope.txt}" ]]; then
    d=$(head -n1 "${SCOPE_FILE:-${ARTIFACTS_DIR:-/data/artifacts}/scope.txt}" | sed 's/^\*\.//')
  fi
  echo "$d"
}


document_recon() {
  local domain; domain=$(domain_arg "${1:-}"); [[ -z "$domain" ]] && { echo "domain required" >&2; return 1; }
  local out="$OUT_DIR/document_recon.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider metagoofil "$out" "metagoofil -d '${domain}' -t pdf,doc,docx,xls,xlsx,ppt,pptx -l 20 -n 10 -o '${OUT_DIR}/metagoofil' -f '${OUT_DIR}/metagoofil_report.html' 2>/dev/null || true"
  run_provider exiftool_docs "$out" "if [ -d '${OUT_DIR}/metagoofil' ]; then exiftool -r '${OUT_DIR}/metagoofil' 2>/dev/null | head -300; fi || true"
  cp "$out" "${ARTIFACTS_DIR}/doc_metadata.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}

extract_metadata() {
  local target; target=$(target_arg "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/extract_metadata.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  local in="$target"
  if [[ -f "$target" ]]; then in="$target"; fi
  run_provider exiftool "$out" "exiftool '${in}' 2>/dev/null || true"
  run_provider strings_meta "$out" "strings -n 6 '${in}' 2>/dev/null | head -200 || true"
  run_provider pdfinfo "$out" "pdfinfo '${in}' 2>/dev/null || true"
  cp "$out" "${ARTIFACTS_DIR}/metadata.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}
ACTION="${1:-}"; case "$ACTION" in
  extract_metadata) shift; extract_metadata "$@" ;;
  document_recon) shift; document_recon "$@" ;;
  *) echo "Usage: $0 {extract_metadata|document_recon} [target]" >&2; exit 1 ;;
esac
