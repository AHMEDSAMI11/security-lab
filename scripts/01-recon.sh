#!/usr/bin/env bash
# 01-recon.sh :: host discovery + port/service/OS scan
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

authorize_attack "reconnaissance / port scanning"
require_iface "${LAB_IFACE}"

OUT="${LOGS_DIR}/nmap-$(timestamp)"
mkdir -p "${OUT}"

hdr "Host discovery: ${LAB_NET}"
nmap -sn "${LAB_NET}" -oN "${OUT}/discovery.txt"
ok "who is up:"
grep -E 'Nmap scan report' "${OUT}/discovery.txt" | sed 's/Nmap scan report for /  -> /'

hdr "TCP SYN + version + OS scan: ${TARGET_IP}"
# Requires root for -sS and -O; fall back gracefully.
NMAP_ARGS=(-sS -sV -O -p- --min-rate 1000 -T4 "${TARGET_IP}" -oN "${OUT}/scan.txt")
if [[ $EUID -eq 0 ]]; then
  nmap "${NMAP_ARGS[@]}"
else
  warn "not root: running unprivileged connect scan (-sT, no -O)"
  nmap -sT -sV -p- --min-rate 1000 -T4 "${TARGET_IP}" -oN "${OUT}/scan.txt"
fi

# CVEs for the detected services (needs version data)
hdr "Vulnerability script pass (top services)"
nmap -sV --script "vuln" -p 21,22,23,25,80,139,445,3306,5432,8180 "${TARGET_IP}" \
  -oN "${OUT}/vuln.txt" 2>/dev/null || warn "vuln script pass skipped"

ok "artifacts in ${OUT}/"
echo "${OUT}" > "${LOGS_DIR}/last-nmap-dir"
