#!/usr/bin/env bash
set -euo pipefail

ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"

init_action() {
  local cap="$1" action="$2"
  OUT_DIR="${ARTIFACTS_DIR}/${cap}"
  RAW_FILE="${OUT_DIR}/${action}.raw.txt"
  OUT_FILE="${OUT_DIR}/${action}.txt"
  FAIL_FILE="${OUT_DIR}/${action}.providers_failed.txt"
  mkdir -p "${OUT_DIR}"
  : > "${RAW_FILE}"
  : > "${OUT_FILE}"
  : > "${FAIL_FILE}"
}

domain_arg() {
  local domain="${1:-${TARGET:-}}"
  if [[ -z "${domain}" && -s "${SCOPE_FILE}" ]]; then domain=$(head -n1 "${SCOPE_FILE}" | sed 's/^\*\.//'); fi
  echo "${domain}"
}

url_arg() {
  local u="${1:-${TARGET:-}}"
  if [[ -z "$u" && -s "$SCOPE_FILE" ]]; then u="https://$(head -n1 "$SCOPE_FILE"|sed 's/^\*\.//')"; fi
  echo "$u"
}

# Run a provider command, append only provider evidence to RAW_FILE, record status.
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



# Same but command is passed as already-safe single string; keeps compatibility.
run_provider_sh() {
  run_provider "$@"
}

finalize_action() {
  # OUT_FILE is clean evidence for parser: raw minus our markers and banner-like lines
  grep -vE '^### (PROVIDER:|CMD:|END PROVIDER:)' "${RAW_FILE}" | sed '/^[[:space:]]*$/N;/^\n$/D' > "${OUT_FILE}" || true
  cp "${OUT_FILE}" "${OUT_DIR}/last.txt" 2>/dev/null || true
  cat "${OUT_FILE}"
  [[ -s "${OUT_FILE}" ]]
}
