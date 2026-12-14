#!/usr/bin/env bash
# 06-purple-validate.sh :: PURPLE LOOP
#   run an attack, then prove Suricata detected it.
# Usage: 06-purple-validate.sh {recon|brute|arpspoof|all}
#
# For each technique we look for the specific SID our local.rules emit.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

WHICH="${1:-all}"
authorize_attack "purple-team detection validation (runs live attacks)"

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
  # Suricata 7/8 cannot load `alert arp`, so this technique is proven with the
  # out-of-band detector (plus a Suricata SID check when a build does support it).
  hdr "Attack: ARP spoof  (expect ARP cache poisoning)"
  local gw="${GATEWAY_IP:-$(detect_default_gw 2>/dev/null || true)}"
  if [[ -z "${gw}" ]]; then warn "no gateway known -- skipping ARP technique"; return; fi
  mark_alert_epoch
  "${PROJECT_ROOT}/scripts/detect-arp.sh" 12 > "${LOGS_DIR}/arp-detect.out" 2>&1 &
  local det=$!
  sleep 1
  timeout 10 arpspoof -i "${LAB_IFACE}" -t "${TARGET_IP}" "${gw}" >/dev/null 2>&1 || true
  wait "${det}" 2>/dev/null || true
  local base sid_hits=0
  base="$(cat "${LOGS_DIR}/.alert_baseline" 2>/dev/null || echo 0)"
  [[ -f "${SURICATA_FASTLOG}" ]] && sid_hits="$(tail -n "+$((base+1))" "${SURICATA_FASTLOG}" | grep -c -E ':1000003:' || true)"
  if grep -q 'ARP POISONING DETECTED' "${LOGS_DIR}/arp-detect.out" || [[ "${sid_hits:-0}" -gt 0 ]]; then
    ok "DETECTED: arp-spoof  (arp-detector${sid_hits:+, sid:1000003 x${sid_hits}})"
    printf 'PASS  %-28s %s\n' "arp-spoof" "arp-detector" | tee -a "${RESULTS}"
    pass=$((pass+1))
  else
    warn "MISSED:   arp-spoof (detector saw no poisoning)"
    printf 'FAIL  %-28s %s\n' "arp-spoof" "(no poisoning seen)" | tee -a "${RESULTS}"
    fail=$((fail+1))
  fi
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
