#!/usr/bin/env bash
# =============================================================================
#  detect-arp.sh :: out-of-band ARP-cache-poisoning detector.
#
#  Suricata 7.x/8.x reject `alert arp` rules (ARP is not an app-layer protocol),
#  so ARP spoofing is detected here instead — independent of the IDS.
#
#  Usage:
#     detect-arp.sh [SECS]        # watch the lab NIC for SECS (default 15)
#     detect-arp.sh --parse FILE  # analyse a saved tcpdump arp capture
#
#  Exit status: 0 = poisoning detected, 3 = clean, 2 = usage error.
# =============================================================================
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

MODE="watch"; SECS=15; INFILE=""
case "${1:-}" in
  --parse) MODE="parse"; INFILE="${2:-}"; [[ -n "${INFILE}" ]] || die "usage: detect-arp.sh --parse <file>" ;;
  "")      : ;;
  *[!0-9]*) die "usage: detect-arp.sh [SECS] | --parse FILE" ;;
  *)       SECS="$1" ;;
esac

RAW="$(mktemp)"; NEIGH="$(mktemp)"
trap 'rm -f "${RAW}" "${NEIGH}"' EXIT
OUT="${REPORTS_DIR}/arp-detect-$(timestamp).txt"

# Analyse a raw tcpdump text stream against the local neighbour table.
# Prints a report on stdout; exits 0 if poisoning is found, 3 if clean.
analyse() {
  python3 - "$1" "$2" "$3" <<'PY'
import re, sys
raw_f, neigh_f, gw = sys.argv[1], sys.argv[2], sys.argv[3]
reply_re = re.compile(r'ARP, Reply (\d+\.\d+\.\d+\.\d+) is-at ([0-9a-fA-F:]{17})')
neigh_re = re.compile(r'^(\d+\.\d+\.\d+\.\d+)\s.*lladdr ([0-9a-fA-F:]{17})')

known = {}
try:
    for line in open(neigh_f, errors='replace'):
        m = neigh_re.search(line)
        if m:
            known[m.group(1)] = m.group(2).lower()
except FileNotFoundError:
    pass

per_ip, claims, n = {}, {}, 0
try:
    fh = open(raw_f, errors='replace')
except FileNotFoundError:
    fh = []
for line in fh:
    m = reply_re.search(line)
    if not m:
        continue
    n += 1
    ip, mac = m.group(1), m.group(2).lower()
    per_ip.setdefault(ip, set()).add(mac)
    claims.setdefault(mac, set()).add(ip)

findings = []
for ip, macs in sorted(per_ip.items()):
    if len(macs) > 1:
        findings.append(f"IP {ip} was claimed by {len(macs)} different MACs: {', '.join(sorted(macs))}")
    for mac in sorted(macs):
        if ip in known and known[ip] != mac:
            findings.append(f"IP {ip} advertised as {mac} but the real neighbour MAC is {known[ip]}")
if gw and gw in per_ip and gw in known:
    for mac in per_ip[gw]:
        if mac != known[gw]:
            findings.append(f"GATEWAY {gw} is being spoofed (seen {mac}, expected {known[gw]})")
for mac, ips in sorted(claims.items()):
    if len(ips) >= 3:
        findings.append(f"MAC {mac} claimed {len(ips)} different IPs: {', '.join(sorted(ips))}")

print(f"ARP replies observed: {n}")
if findings:
    print("")
    print("ARP POISONING DETECTED")
    for f in dict.fromkeys(findings):
        print("  - " + f)
    sys.exit(0)
print("No ARP cache poisoning observed in this window.")
sys.exit(3)
PY
}

if [[ "${MODE}" == "watch" ]]; then
  need_root "$@"
  resolve_iface
  require_iface "${LAB_IFACE}"
  have tcpdump || die "tcpdump not installed"
  GW="${GATEWAY_IP:-$(detect_default_gw 2>/dev/null || true)}"
  ip neigh show > "${NEIGH}" 2>/dev/null || true
  hdr "ARP-spoof detector :: ${LAB_IFACE} for ${SECS}s (gateway ${GW:-unknown})"
  info "capturing ARP (Ctrl-C to stop early)..."
  timeout "${SECS}" tcpdump -i "${LAB_IFACE}" -n -l arp > "${RAW}" 2>/dev/null || true
else
  GW="${GATEWAY_IP:-}"
  cp "${INFILE}" "${RAW}"
  hdr "ARP-spoof detector :: analysing ${INFILE}"
fi

set +e
{
  printf '# ARP-spoof detection -- %s\n' "$(date '+%Y-%m-%d %H:%M:%S')"
  printf '# interface: %s   gateway: %s\n\n' "${LAB_IFACE:-n/a}" "${GW:-unknown}"
  analyse "${RAW}" "${NEIGH}" "${GW}"
} > "${OUT}"
ARP_RC=$?
set -e

cat "${OUT}"
echo
case "${ARP_RC}" in
  0) ok   "ARP poisoning DETECTED -- report: ${OUT}" ;;
  3) info "no ARP poisoning in this window -- report: ${OUT}" ;;
  *) warn "detector error (rc=${ARP_RC})" ;;
esac
exit "${ARP_RC}"
