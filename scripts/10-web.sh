#!/usr/bin/env bash
# 10-web.sh :: web application track against a lab target.
#   whatweb fingerprint -> nikto -> gobuster/ffuf dir-busting -> optional sqlmap
# Every stage is skipped gracefully if its tool is missing.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

authorize_attack "web application testing"

OUT="${LOGS_DIR}/web-$(timestamp)"
mkdir -p "${OUT}"

# --- discover HTTP(S) services from the latest scan (fallback: common ports) --
LAST_NMAP="$(cat "${LOGS_DIR}/last-nmap-dir" 2>/dev/null || true)"
PORTS=()
if [[ -n "${LAST_NMAP}" && -f "${LAST_NMAP}/scan.txt" ]]; then
  while read -r p; do PORTS+=("$p"); done < <(
    grep -E '^[0-9]+/tcp +open +http' "${LAST_NMAP}/scan.txt" \
      | cut -d/ -f1 | sort -un)
fi
[[ ${#PORTS[@]} -gt 0 ]] || PORTS=(${WEB_PORTS:-80 8080 8180})
hdr "Web testing: ${TARGET_IP} ports ${PORTS[*]}"

DIRLIST="${PROJECT_ROOT}/wordlists/dirs.txt"

for port in "${PORTS[@]}"; do
  scheme=http; [[ "${port}" == "443" ]] && scheme=https
  base="${scheme}://${TARGET_IP}:${port}"
  hdr "→ ${base}"

  if have whatweb; then
    info "whatweb fingerprint"
    whatweb -q --no-errors "$base" 2>/dev/null | tee "${OUT}/whatweb-${port}.txt" || true
  fi

  if have nikto; then
    info "nikto scan (this takes a moment)"
    nikto -ask no -host "$base" -o "${OUT}/nikto-${port}.txt" -Format txt >/dev/null 2>&1 || true
    ok "nikto: ${OUT}/nikto-${port}.txt"
  fi

  if have gobuster && [[ -f "${DIRLIST}" ]]; then
    info "gobuster dir"
    gobuster dir -q -u "$base" -w "${DIRLIST}" -t 20 -k \
      -o "${OUT}/gobuster-${port}.txt" >/dev/null 2>&1 \
      && ok "gobuster: ${OUT}/gobuster-${port}.txt" \
      || warn "gobuster found nothing / failed"
  elif have ffuf && [[ -f "${DIRLIST}" ]]; then
    info "ffuf dir"
    ffuf -s -u "${base}/FUZZ" -w "${DIRLIST}" -of md -o "${OUT}/ffuf-${port}.md" >/dev/null 2>&1 \
      && ok "ffuf: ${OUT}/ffuf-${port}.md" || warn "ffuf failed"
  else
    warn "no gobuster/ffuf — skipping directory busting"
  fi
done

# --- sqlmap: only when the user names a parameterised URL --------------------
if [[ -n "${SQLMAP_URL:-}" ]]; then
  have sqlmap || die "sqlmap not installed"
  hdr "sqlmap: ${SQLMAP_URL}"
  info "session files in ${OUT}/sqlmap"
  sqlmap -u "${SQLMAP_URL}" --batch --smart --level 2 --risk 2 \
         --output-dir="${OUT}/sqlmap" 2>&1 | tee "${OUT}/sqlmap.log" || true
else
  warn "sqlmap skipped — pass a URL with a parameter, e.g. SQLMAP_URL='http://TARGET/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit'"
fi

echo
ok "web artifacts in ${OUT}/"
