#!/usr/bin/env bash
# Capability: recon.report
# Actions: render_report
set -euo pipefail
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${SCOPE_FILE:-${ARTIFACTS_DIR}/scope.txt}"
OUT_DIR="${ARTIFACTS_DIR}/recon_report"
mkdir -p "${OUT_DIR}"
render_report() {
  local out="${OUT_DIR}/report.md"
  {
    echo "# Recon Report"
    echo
    echo "## Scope"
    if [[ -s "${ARTIFACTS_DIR}/scope.txt" ]]; then cat "${ARTIFACTS_DIR}/scope.txt"; else echo "(no scope.txt)"; fi
    echo
    echo "## Subdomains"
    if [[ -s "${ARTIFACTS_DIR}/subs.txt" ]]; then echo "Count: $(wc -l < "${ARTIFACTS_DIR}/subs.txt" | tr -d ' ')"; echo; head -100 "${ARTIFACTS_DIR}/subs.txt"; else echo "(none)"; fi
    echo
    echo "## Live Hosts"
    if [[ -s "${ARTIFACTS_DIR}/live.txt" ]]; then echo "Count: $(wc -l < "${ARTIFACTS_DIR}/live.txt" | tr -d ' ')"; echo; head -100 "${ARTIFACTS_DIR}/live.txt"; else echo "(none)"; fi
    echo
    echo "## Ports"
    if [[ -s "${ARTIFACTS_DIR}/ports.txt" ]]; then head -100 "${ARTIFACTS_DIR}/ports.txt"; else echo "(none)"; fi
    echo
    echo "## URLs"
    if [[ -s "${ARTIFACTS_DIR}/urls.txt" ]]; then echo "Count: $(wc -l < "${ARTIFACTS_DIR}/urls.txt" | tr -d ' ')"; echo; head -100 "${ARTIFACTS_DIR}/urls.txt"; else echo "(none)"; fi
    echo
    echo "## Findings / Notes"
    if [[ -s "${ARTIFACTS_DIR}/takeover.txt" ]]; then echo "### Takeover"; head -100 "${ARTIFACTS_DIR}/takeover.txt"; fi
    if [[ -s "${ARTIFACTS_DIR}/secrets.txt" ]]; then echo "### Secrets"; head -100 "${ARTIFACTS_DIR}/secrets.txt"; fi
  } > "$out"
  cp "$out" "${ARTIFACTS_DIR}/report.md" 2>/dev/null || true
  cat "$out"
  [[ -s "$out" ]]
}
ACTION="${1:-render_report}"; case "$ACTION" in render_report) shift || true; render_report "$@";; *) echo "Usage: $0 {render_report}" >&2; exit 1;; esac
