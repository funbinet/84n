#!/usr/bin/env bash
# Capability: recon.dns-mapping
# Actions: record_dump, mail_auth, zone_transfer, soa_ns, authoritative_trace
set -euo pipefail

ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
OUT_DIR="${ARTIFACTS_DIR}/recon_dns-mapping"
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
    local domain="${1:-${TARGET:-}}"
    if [[ -z "${domain}" && -s "${SCOPE_FILE}" ]]; then domain=$(head -n1 "${SCOPE_FILE}" | sed 's/^\*\.//'); fi
    echo "${domain}"
}

record_dump() {
    local domain; domain=$(domain_arg "${1:-}")
    [[ -z "${domain}" ]] && { echo "[record_dump] ERROR: domain required" >&2; return 1; }
    local out_file="${OUT_DIR}/record_dump.txt"; : > "${out_file}"; : > "${out_file}.raw"; : > "${out_file}.provider_failures"

    run_provider "dig_any" "${out_file}" "dig +noall +answer '${domain}' ANY 2>/dev/null || true"
    run_provider "dig_a" "${out_file}" "dig +short A '${domain}' 2>/dev/null | sed 's/^/A\t/' || true"
    run_provider "dig_aaaa" "${out_file}" "dig +short AAAA '${domain}' 2>/dev/null | sed 's/^/AAAA\t/' || true"
    run_provider "dig_cname" "${out_file}" "dig +short CNAME '${domain}' 2>/dev/null | sed 's/^/CNAME\t/' || true"
    run_provider "dnsrecon_std" "${out_file}" "dnsrecon -d '${domain}' -t std 2>/dev/null || true"
    run_provider "dnsx_json" "${out_file}" "printf '%s\n' '${domain}' | dnsx -silent -json -a -aaaa -cname -ns -mx -txt -soa 2>/dev/null || true"

    sort -u "${out_file}" -o "${out_file}" 2>/dev/null || true
    # publish canonical
    cp "${out_file}" "${ARTIFACTS_DIR}/dns_records.txt" 2>/dev/null || true
    cat "${out_file}"
    [[ -s "${out_file}" ]]
}

mail_auth() {
    local domain; domain=$(domain_arg "${1:-}")
    [[ -z "${domain}" ]] && { echo "[mail_auth] ERROR: domain required" >&2; return 1; }
    local out_file="${OUT_DIR}/mail_auth.txt"; : > "${out_file}"; : > "${out_file}.raw"; : > "${out_file}.provider_failures"

    run_provider "dig_mx" "${out_file}" "dig +short MX '${domain}' 2>/dev/null | sed 's/^/MX\t/' || true"
    run_provider "dig_txt" "${out_file}" "dig +short TXT '${domain}' 2>/dev/null | sed 's/^/TXT\t/' || true"
    run_provider "dig_spf" "${out_file}" "dig +short TXT '${domain}' 2>/dev/null | grep -i 'v=spf1' | sed 's/^/SPF\t/' || true"
    run_provider "dig_dmarc" "${out_file}" "dig +short TXT '_dmarc.${domain}' 2>/dev/null | sed 's/^/DMARC\t/' || true"
    run_provider "dig_dkim_selector" "${out_file}" "for sel in default google selector1 selector2 k1; do v=\$(dig +short TXT \"\${sel}._domainkey.${domain}\" 2>/dev/null || true); [ -n \"\$v\" ] && echo \"DKIM\t\$sel\t\$v\"; done || true"

    sort -u "${out_file}" -o "${out_file}" 2>/dev/null || true
    cp "${out_file}" "${ARTIFACTS_DIR}/mx.txt" 2>/dev/null || true
    cat "${out_file}"
    [[ -s "${out_file}" ]]
}

zone_transfer() {
    local domain; domain=$(domain_arg "${1:-}")
    [[ -z "${domain}" ]] && { echo "[zone_transfer] ERROR: domain required" >&2; return 1; }
    local out_file="${OUT_DIR}/zone_transfer.txt"; : > "${out_file}"; : > "${out_file}.raw"; : > "${out_file}.provider_failures"

    # try AXFR against each NS
    while read -r ns; do
        [[ -z "${ns}" ]] && continue
        run_provider "dig_axfr_${ns%%.*}" "${out_file}" "dig AXFR '${domain}' @${ns} 2>/dev/null || true"
    done < <(dig +short NS "${domain}" 2>/dev/null || true)

    run_provider "dnsrecon_axfr" "${out_file}" "dnsrecon -d '${domain}' -t axfr 2>/dev/null || true"

    sort -u "${out_file}" -o "${out_file}" 2>/dev/null || true
    cat "${out_file}"
    [[ -s "${out_file}" ]]
}

soa_ns() {
    local domain; domain=$(domain_arg "${1:-}")
    [[ -z "${domain}" ]] && { echo "[soa_ns] ERROR: domain required" >&2; return 1; }
    local out_file="${OUT_DIR}/soa_ns.txt"; : > "${out_file}"; : > "${out_file}.raw"; : > "${out_file}.provider_failures"

    run_provider "dig_ns" "${out_file}" "dig +short NS '${domain}' 2>/dev/null | sed 's/^/NS\t/' || true"
    run_provider "dig_soa" "${out_file}" "dig +short SOA '${domain}' 2>/dev/null | sed 's/^/SOA\t/' || true"
    run_provider "whois_ns" "${out_file}" "whois '${domain}' 2>/dev/null | grep -i 'name server' | head -20 || true"

    sort -u "${out_file}" -o "${out_file}" 2>/dev/null || true
    cat "${out_file}"
    [[ -s "${out_file}" ]]
}

authoritative_trace() {
    local domain; domain=$(domain_arg "${1:-}")
    [[ -z "${domain}" ]] && { echo "[authoritative_trace] ERROR: domain required" >&2; return 1; }
    local out_file="${OUT_DIR}/authoritative_trace.txt"; : > "${out_file}"; : > "${out_file}.raw"; : > "${out_file}.provider_failures"

    run_provider "dig_trace" "${out_file}" "dig +trace '${domain}' 2>/dev/null | tail -120 || true"
    run_provider "dig_authority" "${out_file}" "dig +noall +authority '${domain}' 2>/dev/null || true"
    run_provider "dnsrecon_zonewalk" "${out_file}" "dnsrecon -d '${domain}' -t zonewalk 2>/dev/null || true"

    cat "${out_file}"
    [[ -s "${out_file}" ]]
}

ACTION="${1:-}"
case "${ACTION}" in
    record_dump) shift; record_dump "$@" ;;
    mail_auth) shift; mail_auth "$@" ;;
    zone_transfer) shift; zone_transfer "$@" ;;
    soa_ns) shift; soa_ns "$@" ;;
    authoritative_trace) shift; authoritative_trace "$@" ;;
    *)
        echo "Usage: $0 {record_dump|mail_auth|zone_transfer|soa_ns|authoritative_trace} [domain]" >&2
        exit 1
        ;;
esac
