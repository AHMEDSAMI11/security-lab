#!/usr/bin/env bash
# run-all.sh :: full kill-chain demo wrapped in a capture + validation pass.
#   preflight -> capture(start) -> recon -> brute -> arpspoof -> capture(stop)
#   -> analyze -> purple validate -> report
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

authorize_attack "FULL kill-chain run (recon, brute force, ARP-spoof MITM)"
# Children would otherwise re-prompt for each phase; authorize once here.
export ASSUME_YES=1
hdr "FULL LAB RUN"

bash "${PROJECT_ROOT}/scripts/00-preflight.sh"
bash "${PROJECT_ROOT}/scripts/04-capture.sh" start

bash "${PROJECT_ROOT}/scripts/01-recon.sh"
bash "${PROJECT_ROOT}/scripts/02-brute.sh"
bash "${PROJECT_ROOT}/scripts/03-arpspoof.sh" 20 0

bash "${PROJECT_ROOT}/scripts/04-capture.sh" stop

PCAP="$(newest_pcap || true)"
[[ -n "${PCAP}" ]] && bash "${PROJECT_ROOT}/scripts/05-analyze-pcap.sh" "${PCAP}"

bash "${PROJECT_ROOT}/scripts/06-purple-validate.sh" all || true
bash "${PROJECT_ROOT}/scripts/07-report.sh"

ok "full run complete. Everything on the lab network only."
