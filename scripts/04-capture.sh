#!/usr/bin/env bash
# 04-capture.sh :: orchestrate a tcpdump capture around an attack.
# Usage: 04-capture.sh start        -> begin background capture
#        04-capture.sh stop         -> stop background capture
#        04-capture.sh run [secs]   -> capture for N seconds then stop
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

resolve_iface
require_iface "${LAB_IFACE}"
have tcpdump || die "tcpdump not installed"
PCAP="${CAPTURES_DIR}/${PCAP_NAME}"
PIDF="${LOGS_DIR}/capture.pid"

action="${1:-run}"

case "${action}" in
  start)
    [[ -f "${PIDF}" ]] && { warn "capture already running (pid $(cat "${PIDF}"))"; exit 0; }
    info "capturing on ${LAB_IFACE} -> ${PCAP}"
    # Host filter keeps the capture centred on lab hosts only.
    tcpdump -i "${LAB_IFACE}" -s "${SNAPLEN}" -w "${PCAP}" \
            "host ${TARGET_IP} or host ${GATEWAY_IP}" >/dev/null 2>&1 &
    echo $! > "${PIDF}"
    ok "capture pid $(cat "${PIDF}")"
    ;;
  stop)
    if [[ -f "${PIDF}" ]]; then
      kill "$(cat "${PIDF}")" 2>/dev/null || true
      rm -f "${PIDF}"
      ok "capture stopped -> ${PCAP}"
    else
      warn "no capture.pid found"
    fi
    ;;
  run)
    secs="${2:-20}"
    info "capturing ${secs}s -> ${PCAP}  (fire your attack now)"
    timeout "${secs}" tcpdump -i "${LAB_IFACE}" -s "${SNAPLEN}" -w "${PCAP}" \
            "host ${TARGET_IP} or host ${GATEWAY_IP}" >/dev/null 2>&1 || true
    ok "wrote ${PCAP} ($(du -h "${PCAP}" 2>/dev/null | cut -f1))"
    ;;
  *) die "usage: 04-capture.sh {start|stop|run [secs]}" ;;
esac
