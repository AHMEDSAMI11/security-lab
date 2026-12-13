#!/usr/bin/env bash
# 00-preflight.sh :: verify the lab is wired correctly BEFORE any attack.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

resolve_target

hdr "Preflight / lab verification"

info "attacker interface : ${LAB_IFACE}"
info "attacker ip        : ${ATTACKER_IP}"
info "target             : ${TARGET_IP}"
info "lab network        : ${LAB_NET}"
echo

# 1. Interface
require_iface "${LAB_IFACE}"
ok "interface ${LAB_IFACE} present"

# 2. Attacker address on the lab net
if ip -4 addr show "${LAB_IFACE}" | grep -q "${ATTACKER_IP%/*}"; then
  ok "attacker ${ATTACKER_IP} is bound to ${LAB_IFACE}"
else
  warn "attacker ${ATTACKER_IP} NOT found on ${LAB_IFACE} — check lab.conf"
  ip -br -4 addr show "${LAB_IFACE}" || true
fi

# 3. Safety guard on the target
require_lab_target "${TARGET_IP}"
ok "safety guard: ${TARGET_IP} is inside ${LAB_NET}"

# 4. Connectivity
if ping_target "${TARGET_IP}" 3; then
  ok "target ${TARGET_IP} reachable"
else
  die "target ${TARGET_IP} unreachable — bring up the VM and the host-only adapter"
fi

# 5. ARP sanity (useful for the spoofing step)
if have arp; then
  info "arp entry:"; arp -n "${TARGET_IP}" || true
fi

# 6. Tooling
hdr "Tooling"
for t in nmap hydra tcpdump tshark arpspoof ip iptables; do
  if have "$t"; then ok "$t"; else warn "$t MISSING (install before use)"; fi
done

hdr "Preflight complete"
ok "lab looks healthy. Next: make recon"
