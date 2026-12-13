#!/usr/bin/env bash
# 07-report.sh :: assemble an evidence-backed Markdown report from artifacts.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

OUT="${REPORTS_DIR}/pentest-report-$(timestamp).md"
LAST_NMAP="$(cat "${LOGS_DIR}/last-nmap-dir" 2>/dev/null || true)"
LAST_PCAP="$(newest_pcap || true)"

{
  echo "# Security Lab — Engagement Report"
  echo
  echo "- **Date:** $(date '+%Y-%m-%d %H:%M:%S')"
  echo "- **Attacker:** ${ATTACKER_IP} (${LAB_IFACE})"
  echo "- **Target:** ${TARGET_IP}"
  echo "- **Lab network:** ${LAB_NET}"
  echo "- **Scope:** isolated host-only lab. No external systems touched."
  echo
  echo "## 1. Executive summary"
  echo "_Automated scaffold — complete the narrative._"
  echo
  echo "## 2. Reconnaissance"
  if [[ -n "${LAST_NMAP}" && -f "${LAST_NMAP}/scan.txt" ]]; then
    echo '```'
    grep -E '^[0-9]+/tcp' "${LAST_NMAP}/scan.txt" || true
    echo '```'
  else
    echo "_no nmap output found — run \`make recon\`_"
  fi
  echo
  echo "## 3. Exploitation"
  echo "- **SSH brute force:** $(ls -1t "${LOGS_DIR}"/hydra-*.log 2>/dev/null | head -1 || echo 'n/a')"
  echo "- **ARP spoofing (MITM):** see captures + analysis"
  echo
  echo "## 4. Evidence / captures"
  if [[ -n "${LAST_PCAP}" ]]; then
    echo "- Capture: \`${LAST_PCAP}\`"
    echo "- SHA256: \`$(sha256sum "${LAST_PCAP}" | cut -d' ' -f1)\`"
    echo
    echo "### Wireshark display filters used"
    echo '```'
    echo "tcp.port == 22"
    echo "arp"
    echo "icmp"
    echo '```'
  else
    echo "_no capture found — run \`make capture\`_"
  fi
  echo
  echo "## 5. Detection (Suricata)"
  echo "| Technique | ATT&CK | Detected |"
  echo "|-----------|--------|----------|"
  latest_val="$(ls -1t "${REPORTS_DIR}"/validation-*.txt 2>/dev/null | head -1 || true)"
  if [[ -n "${latest_val}" ]]; then
    awk '/^(PASS|FAIL)/{d=($1=="PASS")?"yes":"no"; printf "| %s | | %s |\n",$2,d}' "${latest_val}"
  else
    echo "| _run make validate_ | | |"
  fi
  echo
  echo "## 6. Recommendations"
  echo "1. Rotate the compromised lab credential."
  echo "2. Enforce key-based SSH auth; disable password auth."
  echo "3. Enable Dynamic ARP Inspection / port security on the switch."
  echo "4. Tune Suricata thresholds to the environment's normal baseline."
} > "${OUT}"

ok "report written to ${OUT}"
