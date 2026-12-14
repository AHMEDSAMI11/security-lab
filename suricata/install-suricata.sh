#!/usr/bin/env bash
# suricata/install-suricata.sh :: install + wire up Suricata for this lab.
source "$(dirname "${BASH_SOURCE[0]}")/../scripts/lib.sh"
need_root "$@"

hdr "Installing Suricata"
if ! have suricata; then
  apt update
  apt install -y suricata || die "apt install suricata failed"
fi
ok "suricata version: $(suricata --version 2>/dev/null | head -1)"

# Pull the ET rulesets used by the exercise.
hdr "Updating rulesets (emerging-scan / emerging-attack_response)"
suricata-update enable-source et/open 2>/dev/null || true
suricata-update update-sources 2>/dev/null || true
suricata-update 2>/dev/null || warn "suricata-update failed (offline?)"

# Install our custom rules.
hdr "Deploying local.rules"
install -d /etc/suricata/rules
install -m 0644 "${PROJECT_ROOT}/${SURICATA_RULE_SRC}" /etc/suricata/rules/local.rules
ok "installed -> /etc/suricata/rules/local.rules"

# Optional ARP rule: only deploy it on builds whose engine accepts `alert arp`.
# Suricata 7.x/8.x reject it ("protocol arp cannot be used in a signature"),
# in which case ARP spoofing is caught by scripts/detect-arp.sh instead.
if [[ -f "${PROJECT_ROOT}/suricata/local-arp.rules" ]]; then
  if suricata -T -S "${PROJECT_ROOT}/suricata/local-arp.rules" >/dev/null 2>&1; then
    install -m 0644 "${PROJECT_ROOT}/suricata/local-arp.rules" /etc/suricata/rules/local-arp.rules
    ok "installed -> /etc/suricata/rules/local-arp.rules (build supports alert arp)"
  else
    warn "this Suricata build rejects 'alert arp'; ARP spoofing stays covered by scripts/detect-arp.sh"
  fi
fi

# Make sure the yaml loads local.rules (idempotent insert).
if ! grep -q 'local.rules' /etc/suricata/suricata.yaml 2>/dev/null; then
  warn "add 'local.rules' to rule-files in ${SURICATA_CONF} if it is missing:"
  warn "  rule-files:"
  warn "    - suricata.rules"
  warn "    - local.rules"
else
  ok "suricata.yaml already references local.rules"
fi

hdr "Config test"
suricata -T -c "${SURICATA_CONF}" -v || die "config test FAILED"

hdr "Enable service"
systemctl enable --now suricata 2>/dev/null || warn "could not start via systemd; run manually:"
ok "done. Start it with:  make detect-start"
