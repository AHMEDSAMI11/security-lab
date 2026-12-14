#!/usr/bin/env bash
# 05-analyze-pcap.sh :: turn a capture into evidence + a ready-made report.
# Auto-detects tshark; falls back to tcpdump for the raw summary.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

PCAP="${1:-}"
[[ -n "${PCAP}" ]] || PCAP="$(newest_pcap)"
[[ -f "${PCAP}" ]] || die "no pcap found (pass one: 05-analyze-pcap.sh captures/cap.pcap)"

OUT="${ANALYSIS_DIR}/$(basename "${PCAP}").analysis.txt"
: > "${OUT}"

say() { printf '%s\n' "$*" | tee -a "${OUT}"; }

say "==================================================================="
say " PCAP analysis report"
say " file     : ${PCAP}"
say " generated: $(date)"
say " sha256   : $(sha256sum "${PCAP}" | cut -d' ' -f1)"
say " size     : $(du -h "${PCAP}" | cut -f1)"
say "==================================================================="
say

if have tshark; then
  CAPS=(-r "${PCAP}")

  say "--- Protocol hierarchy -------------------------------------------"
  tshark "${CAPS[@]}" -q -z io,phs 2>/dev/null | tee -a "${OUT}" || true
  say
  say "--- Conversations (IPv4) -----------------------------------------"
  tshark "${CAPS[@]}" -q -z conv,ip 2>/dev/null | tee -a "${OUT}" || true
  say
else
  warn "tshark missing; using tcpdump summary only"
fi

summary_filter() {
  local label="$1" filter="$2"
  say "--- ${label}  [filter: ${filter}] --------------------------------"
  if have tshark; then
    tshark -r "${PCAP}" -Y "${filter}" 2>/dev/null | head -40 | tee -a "${OUT}" || true
  else
    tcpdump -nn -r "${PCAP}" "${filter}" 2>/dev/null | head -40 | tee -a "${OUT}" || true
  fi
  say
}

summary_filter "SSH traffic"    "tcp.port == 22"
summary_filter "ARR/ICMP"       "arp or icmp"
summary_filter "ARP only"       "arp"

# Extra insight: SSH login attempts (usernames) if present.
if have tshark; then
  say "--- SSH authentication attempts (usernames) ----------------------"
  tshark -r "${PCAP}" -Y 'ssh.message_code == 50' \
         -T fields -e ip.src -e tcp.srcport -e ssh.auth_username 2>/dev/null \
         | tee -a "${OUT}" || true
  say
fi

ok "analysis written to ${OUT}"
