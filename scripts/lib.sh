#!/usr/bin/env bash
# =============================================================================
#  lib.sh :: shared helpers + SAFETY GUARD
#  Sourced by every other script. Nothing here talks to the network.
# =============================================================================
set -euo pipefail

# --- Locate project root ----------------------------------------------------
LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${LIB_DIR}/.." && pwd)"
CONF="${PROJECT_ROOT}/lab.conf"

[[ -f "${CONF}" ]] || { echo "FATAL: missing ${CONF}"; exit 2; }
# shellcheck source=/dev/null
source "${CONF}"

CAPTURES_DIR="${PROJECT_ROOT}/captures"
ANALYSIS_DIR="${PROJECT_ROOT}/analysis"
REPORTS_DIR="${PROJECT_ROOT}/reports"
LOGS_DIR="${PROJECT_ROOT}/logs"
mkdir -p "${CAPTURES_DIR}" "${ANALYSIS_DIR}" "${REPORTS_DIR}" "${LOGS_DIR}"

# --- Pretty output ----------------------------------------------------------
if [[ -t 1 ]]; then
  C_R=$'\e[31m'; C_G=$'\e[32m'; C_Y=$'\e[33m'; C_B=$'\e[34m'; C_C=$'\e[36m'; C_N=$'\e[0m'; C_BOLD=$'\e[1m'
else
  C_R=""; C_G=""; C_Y=""; C_B=""; C_C=""; C_N=""; C_BOLD=""
fi
info()  { printf '%s[*]%s %s\n' "${C_B}" "${C_N}" "$*"; }
ok()    { printf '%s[+]%s %s\n' "${C_G}" "${C_N}" "$*"; }
warn()  { printf '%s[!]%s %s\n' "${C_Y}" "${C_N}" "$*" >&2; }
die()   { printf '%s[x]%s %s\n' "${C_R}" "${C_N}" "$*" >&2; exit 1; }
hdr()   { printf '\n%s%s== %s ==%s\n' "${C_BOLD}" "${C_C}" "$*" "${C_N}"; }

have()  { command -v "$1" >/dev/null 2>&1; }

# --- Interactive / automatic configuration ----------------------------------
# Resolve values from: lab.conf -> environment -> auto-detect -> prompt.
detect_iface() {
  local i
  i="$(ip -o -4 addr show scope global 2>/dev/null | awk '{print $2}' \
        | grep -vE '^(lo|docker|veth|br-|virbr|tun|tap)' | head -1)"
  [[ -n "$i" ]] || i="$(ip route show default 2>/dev/null | awk '{print $5; exit}')"
  printf '%s' "$i"
}
detect_ip_on_iface() {
  [[ -n "$1" ]] || return 1
  ip -o -4 addr show dev "$1" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1
}
detect_default_gw() {
  ip route show default 2>/dev/null | awk '{print $3; exit}'
}
derive_net() {  # ip -> a.b.c.0/24
  printf '%s.0/24' "$(printf '%s' "$1" | cut -d. -f1-3)"
}

# Read one value from the terminal. Never hangs a pipe: uses /dev/tty.
_prompt() {
  local msg="$1" ans="" prompt=""
  prompt="$(printf '%s[?]%s %s: ' "${C_C}" "${C_N}" "${msg}")"
  if [[ -t 0 ]]; then
    read -r -p "${prompt}" ans || true
  elif { : < /dev/tty; } 2>/dev/null; then
    read -r -p "${prompt}" ans < /dev/tty 2>/dev/null || true
  else
    die "value not configured and no interactive terminal — run 'make setup' or set it in lab.conf/env"
  fi
  printf '%s' "${ans}"
}

# Ensure interface + attacker IP are known (auto-detected when possible).
resolve_iface() {
  if [[ -z "${LAB_IFACE}" ]]; then
    LAB_IFACE="$(detect_iface)"
    [[ -n "${LAB_IFACE}" ]] || LAB_IFACE="$(_prompt 'Interface to use (e.g. eth0)')"
  fi
  [[ -n "${LAB_IFACE}" ]] || die "could not determine which interface to use"
  [[ -z "${ATTACKER_IP}" ]] && ATTACKER_IP="$(detect_ip_on_iface "${LAB_IFACE}")"
  export LAB_IFACE ATTACKER_IP
}

# Ensure the target + lab network are known (PROMPTS when unset). Enforces
# the safety guard on whatever the user enters.
resolve_target() {
  resolve_iface
  if [[ -z "${TARGET_IP}" ]]; then
    TARGET_IP="$(_prompt 'TARGET IP (host to attack inside the lab)')"
  fi
  [[ -n "${TARGET_IP}" ]] || die "a target IP is required"
  if [[ -z "${LAB_NET}" ]]; then
    LAB_NET="$(derive_net "${TARGET_IP}")"
    info "derived LAB_NET=${LAB_NET} from target ${TARGET_IP}"
  fi
  [[ -z "${HOME_NET}" ]] && HOME_NET="${LAB_NET}"
  export TARGET_IP LAB_NET HOME_NET
  require_lab_target "${TARGET_IP}"
}

# Ensure the gateway is known (only ARP spoofing needs it).
resolve_gateway() {
  if [[ -z "${GATEWAY_IP}" ]]; then
    local gw; gw="$(detect_default_gw)"
    GATEWAY_IP="$(_prompt "Gateway IP [${gw:-none}]")"
    [[ -n "${GATEWAY_IP}" ]] || GATEWAY_IP="${gw}"
  fi
  [[ -n "${GATEWAY_IP}" ]] || die "a gateway IP is required for ARP spoofing"
  export GATEWAY_IP
  require_lab_target "${GATEWAY_IP}"
}

# --- Safety guard -----------------------------------------------------------
# Convert an IPv4 address to a 32-bit integer.
_ip2int() {
  local a b c d IFS=. ; read -r a b c d <<<"$1"
  echo $(( (a<<24) + (b<<16) + (c<<8) + d ))
}

# Return 0 if $1 is inside CIDR $2 (IPv4 only).
_ip_in_cidr() {
  local ip="$1" cidr="$2" net mask ipi neti maski
  net="${cidr%/*}"; mask="${cidr#*/}"
  [[ "$cidr" == */* ]] || { mask=32; net="$cidr"; }
  maski=$(( 0xffffffff ^ ((1 << (32-mask)) - 1) ))
  ipi=$(_ip2int "$ip")
  neti=$(_ip2int "$net")
  [[ $(( ipi & maski )) -eq $(( neti & maski )) ]]
}

# The guard. Enforces the project rule: attacks stay inside the lab network.
require_lab_target() {
  local ip="${1:-$TARGET_IP}"
  [[ "${ALLOW_NONLAB}" == "1" ]] && { warn "ALLOW_NONLAB=1 — safety guard DISABLED"; return 0; }
  [[ -n "$ip" ]] || die "TARGET_IP is empty in lab.conf"
  if ! _ip_in_cidr "$ip" "$LAB_NET"; then
    die "SAFETY REFUSAL: ${ip} is NOT inside LAB_NET=${LAB_NET}. Refusing to run."
  fi
  # Extra belt-and-braces: require RFC1918 unless explicitly overridden.
  case "$ip" in
    10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) : ;;
    *) die "SAFETY REFUSAL: ${ip} is a public address. Lab only. Aborting." ;;
  esac
  return 0
}

# --- Scope allowlist + explicit authorization gate --------------------------
# The scope file is an explicit allowlist layered on top of the RFC1918 guard.
_scope_path() {
  case "${SCOPE_FILE}" in
    /*) printf '%s' "${SCOPE_FILE}" ;;
    *)  printf '%s' "${PROJECT_ROOT}/${SCOPE_FILE}" ;;
  esac
}
scope_entries() {
  local f; f="$(_scope_path)"
  [[ -f "$f" ]] || return 0
  sed -e 's/#.*//' -e 's/[[:space:]]//g' "$f" | grep -vE '^$' || true
}

# True (0) if $1 is covered by an entry in the scope file.
in_scope() {
  local ip="${1:-$TARGET_IP}" e
  while IFS= read -r e; do
    [[ -z "$e" ]] && continue
    if [[ "$e" == */* ]]; then
      _ip_in_cidr "$ip" "$e" && return 0
    else
      [[ "$ip" == "$e" ]] && return 0
    fi
  done < <(scope_entries)
  return 1
}

# Die unless the target is explicitly listed in the scope file.
enforce_scope() {
  local ip="${1:-$TARGET_IP}" f
  f="$(_scope_path)"
  if [[ ! -f "$f" ]]; then
    warn "no scope file (${SCOPE_FILE}) — relying on the RFC1918 guard alone"
    return 0
  fi
  if in_scope "$ip"; then
    ok "scope: ${ip} is authorized in ${SCOPE_FILE}"
    return 0
  fi
  die "SCOPE REFUSAL: ${ip} is not listed in ${SCOPE_FILE}. Add it explicitly (or run 'make setup') before attacking."
}

# Interactive "type YES" gate. Skipped only via ASSUME_YES=1.
confirm_action() {
  local label="${1:-live attack}" ans
  if [[ "${ASSUME_YES}" == "1" ]]; then
    warn "ASSUME_YES=1 — skipping the authorization prompt"
    return 0
  fi
  printf '\n%s%s  AUTHORIZATION REQUIRED  %s\n' "${C_BOLD}" "${C_R}" "${C_N}" >&2
  printf '  action : %s\n' "${label}" >&2
  printf '  target : %s\n' "${TARGET_IP}" >&2
  if [[ ! -t 0 ]] && ! { : < /dev/tty; } 2>/dev/null; then
    die "non-interactive shell and not authorized (set ASSUME_YES=1 to proceed)"
  fi
  ans="$(_prompt "Type YES to authorize")"
  [[ "$ans" == "YES" ]] || die "not authorized (got '${ans}'); aborting before sending packets"
}

# One-stop gate every offensive script runs: resolve target -> scope -> confirm.
authorize_attack() {
  resolve_target
  enforce_scope "${TARGET_IP}"
  confirm_action "${1:-live attack}"
}

# Verify the interface exists and is up.
require_iface() {
  local ifc="${1:-$LAB_IFACE}"
  ip link show "$ifc" >/dev/null 2>&1 || die "interface ${ifc} not found (set LAB_IFACE in lab.conf)"
}

# True if we can ping the target.
ping_target() {
  local ip="${1:-$TARGET_IP}" n="${2:-3}"
  ping -c "$n" -W 2 "$ip" >/dev/null 2>&1
}

# require root for a command, re-exec via sudo if needed.
need_root() {
  [[ $EUID -eq 0 ]] && return 0
  if have sudo; then
    warn "re-running with sudo..."
    exec sudo -E bash "$0" "$@"
  fi
  die "root required and sudo unavailable"
}

timestamp() { date '+%Y%m%d-%H%M%S'; }

# Find lowest-numbered free RFMON-ish helper: pick tcpdump/tshark last pcap arg
newest_pcap() { ls -1t "${CAPTURES_DIR}"/*.pcap "${CAPTURES_DIR}"/*.pcapng 2>/dev/null | head -1; }
