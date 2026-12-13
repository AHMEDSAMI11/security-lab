#!/usr/bin/env bash
# 06-purple-validate.sh :: PURPLE LOOP
#   run an attack, then prove Suricata detected it.
# Usage: 06-purple-validate.sh {recon|brute|arpspoof|all}
#
# For each technique we look for the specific SID our local.rules emit.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

WHICH="${1:-all}"
resolve_target

RESULTS="${REPORTS_DIR}/validation-$(timestamp).txt"
: > "${RESULTS}"
pass=0; fail=0

suricata_up() { pgrep -x suricata >/dev/null 2>&1; }

mark_alert_epoch() {
  # Record current fast.log length so we only count NEW alerts.
  if [[ -f "${SURICATA_FASTLOG}" ]]; then
    wc -l < "${SURICATA_FASTLOG}" | tr -d ' ' > "${LOGS_DIR}/.alert_baseline"
  else
    echo 0 > "${LOGS_DIR}/.alert_baseline"
  fi
}

check_detected() {
  local label="$1" sid="$2" base hits
  base="$(cat "${LOGS_DIR}/.alert_baseline" 2>/dev/null || echo 0)"
  hits=0
  if [[ -f "${SURICATA_FASTLOG}" ]]; then
    # fast.log renders the SID as [gid:sid:rev], e.g. [1:1000001:1]
    hits="$(tail -n "+$((base+1))" "${SURICATA_FASTLOG}" | grep -c -E ":${sid}:" || true)"
    [[ -z "${hits}" ]] && hits=0
  fi
  if [[ "${hits}" -gt 0 ]]; then
    ok "DETECTED: ${label}  (sid:${sid}, ${hits} hits)"
    printf 'PASS  %-28s sid:%-9s hits:%s\n' "${label}" "${sid}" "${hits}" | tee -a "${RESULTS}"
    pass=$((pass+1))
  else
    warn "MISSED:   ${label}  (sid:${sid} not in fast.log)"
    printf 'FAIL  %-28s sid:%-9s (no alert)\n' "${label}" "${sid}"       | tee -a "${RESULTS}"
    fail=$((fail+1))
  fi
}

hdr "Purple-team detection validation"
if ! suricata_up; then
  warn "suricata is not running — start it: sudo suricata -i ${LAB_IFACE} -c ${SURICATA_CONF}"
fi
printf 'technique detected? report: %s\n\n' "${RESULTS}"
"${PROJECT_ROOT}/scripts/04-capture.sh" start >/dev/null 2>&1 || true

run_recon() {
  hdr "Attack: port scan  (expect sid:1000001)"
  mark_alert_epoch
  nmap -sS -Pn -p 1-1024 --min-rate 500 "${TARGET_IP}" -oN /dev/null >/dev/null 2>&1 || true
  sleep 2; check_detected "port-scan" 1000001
}
run_brute() {
  hdr "Attack: SSH brute force  (expect sid:1000002)"
  mark_alert_epoch
  local wl="${PROJECT_ROOT}/${WORDLIST_SRC}"; [[ -f "${wl}" ]] || wl=/usr/share/wordlists/rockyou.txt
  have hydra && hydra -l "${SSH_USER}" -P "${wl}" -t 4 -f "ssh://${TARGET_IP}" >/dev/null 2>&1 || true
  sleep 2; check_detected "ssh-bruteforce" 1000002
}
run_arpspoof() {
  hdr "Attack: ARP spoof  (expect sid:1000003)"
  mark_alert_epoch
  timeout 12 arpspoof -i "${LAB_IFACE}" -t "${TARGET_IP}" "${GATEWAY_IP}" >/dev/null 2>&1 || true
  sleep 2; check_detected "arp-spoof" 1000003
}

case "${WHICH}" in
  recon)    run_recon ;;
  brute)    run_brute ;;
  arpspoof) run_arpspoof ;;
  all)      run_recon; run_brute; run_arpspoof ;;
  *) die "usage: 06-purple-validate.sh {recon|brute|arpspoof|all}" ;;
esac

"${PROJECT_ROOT}/scripts/04-capture.sh" stop >/dev/null 2>&1 || true

hdr "Detection coverage"
printf '%s\n' "---------------------------------------" | tee -a "${RESULTS}"
printf 'pass=%d  fail=%d\n' "${pass}" "${fail}" | tee -a "${RESULTS}"
ok "report: ${RESULTS}"
[[ "${fail}" -eq 0 ]]
