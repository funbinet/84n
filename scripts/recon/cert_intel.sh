#!/usr/bin/env bash
# Capability: recon.certificate-intel
# Actions: san_collection, cert_metadata, expiry_audit
set -euo pipefail
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
OUT_DIR="${ARTIFACTS_DIR}/recon_certificate-intel"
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


cert_metadata() {
  local domain; domain=$(domain_arg "${1:-}"); [[ -z "$domain" ]] && { echo "domain required" >&2; return 1; }
  local out="$OUT_DIR/cert_metadata.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider openssl_meta "$out" "echo | openssl s_client -servername '${domain}' -connect '${domain}:443' 2>/dev/null | openssl x509 -noout -issuer -subject -dates -serial -fingerprint -ext subjectAltName 2>/dev/null || true"
  run_provider tlsx_json "$out" "echo '${domain}' | tlsx -json -silent -san -cn -so -ex -ss -hash sha256 2>/dev/null || true"
  cp "$out" "${ARTIFACTS_DIR}/cert_meta.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}
expiry_audit() {
  local domain; domain=$(domain_arg "${1:-}"); [[ -z "$domain" ]] && { echo "domain required" >&2; return 1; }
  local out="$OUT_DIR/expiry_audit.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider openssl_expiry "$out" "echo | openssl s_client -servername '${domain}' -connect '${domain}:443' 2>/dev/null | openssl x509 -noout -enddate -issuer -subject 2>/dev/null || true"
  run_provider tlsx_expiry "$out" "echo '${domain}' | tlsx -ex -ss -silent 2>/dev/null || true"
  cp "$out" "${ARTIFACTS_DIR}/cert_expiry.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}

san_collection() {
  local domain; domain=$(domain_arg "${1:-}"); [[ -z "$domain" ]] && { echo "domain required" >&2; return 1; }
  local out="$OUT_DIR/san_collection.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider openssl_san "$out" "echo | openssl s_client -servername '${domain}' -connect '${domain}:443' 2>/dev/null | openssl x509 -noout -ext subjectAltName 2>/dev/null | sed 's/DNS://g; s/, /\\n/g' | sed 's/Subject Alternative Name://g' | sed '/^$/d' || true"
  run_provider tlsx_san "$out" "echo '${domain}' | tlsx -json -silent -san -cn 2>/dev/null || true"
  run_provider crtsh_san "$out" "curl -s --max-time 30 'https://crt.sh/?q=%25.${domain}&output=json' 2>/dev/null | python3 -c \"import sys,json\ntry:\n d=json.load(sys.stdin); s=set()\n for x in d: s.update(str(x.get('name_value','')).split('\\n'))\n print('\\n'.join(sorted(v.strip() for v in s if v.strip())))\nexcept Exception: pass\" || true"
  sort -u "$out" -o "$out" 2>/dev/null || true
  cp "$out" "${ARTIFACTS_DIR}/cert_sans.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}
ACTION="${1:-}"; case "$ACTION" in
  san_collection) shift; san_collection "$@" ;;
  cert_metadata) shift; cert_metadata "$@" ;;
  expiry_audit) shift; expiry_audit "$@" ;;
  *) echo "Usage: $0 {san_collection|cert_metadata|expiry_audit} [domain]" >&2; exit 1 ;;
esac
