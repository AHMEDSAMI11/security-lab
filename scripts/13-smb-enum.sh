#!/usr/bin/env bash
# 13-smb-enum.sh :: SMB/Samba enumeration against a lab target.
#   NetBIOS names -> anonymous share listing -> per-share readability probe
#   -> enum4linux(-ng) deep pass -> nmap SMB NSE.
# Every stage degrades gracefully when its tool is missing.
#
# Purple mapping: touching :445 trips sid 1000010 (SMB access) and any SMBv1
# traffic trips sid 1000020 (SMB exploit attempt) in suricata/local.rules.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

authorize_attack "SMB/Samba enumeration"
require_iface "${LAB_IFACE}"

OUT="${LOGS_DIR}/smb-enum-$(timestamp)"
mkdir -p "${OUT}"

hdr "SMB enumeration: ${TARGET_IP} (139/445)"

# --- 1) NetBIOS name discovery ----------------------------------------------
if have nmblookup; then
  info "nmblookup: NetBIOS names"
  nmblookup -A "${TARGET_IP}" 2>/dev/null | tee "${OUT}/netbios.txt" || true
elif have nbtscan; then
  info "nbtscan: NetBIOS names"
  nbtscan "${TARGET_IP}" 2>/dev/null | tee "${OUT}/netbios.txt" || true
else
  warn "no nmblookup/nbtscan — skipping NetBIOS name discovery"
fi

# --- 2) anonymous share listing ----------------------------------------------
SHARES=()
if have smbclient; then
  info "smbclient: anonymous share listing (null session)"
  smbclient -L "//${TARGET_IP}/" -N -g > "${OUT}/shares-anon.txt" 2>/dev/null || true
  if [[ -s "${OUT}/shares-anon.txt" ]]; then
    ok "shares visible anonymously:"
    awk -F'|' 'NF>=2 {printf "    %-10s %s\n", $1, $2}' "${OUT}/shares-anon.txt"
    # --- 3) probe which shares an anonymous session can actually read ------
    info "probing share readability"
    while IFS= read -r name; do
      [[ -z "${name}" || "${name}" == "IPC$" || "${name}" == "ADMIN$" || "${name}" == "C$" ]] && continue
      if smbclient "//${TARGET_IP}/${name}" -N -c 'ls' > "${OUT}/share-${name}.txt" 2>&1; then
        ok "readable share: ${name}"
        SHARES+=("${name}")
      fi
    done < <(awk -F'|' 'NF>=2 {print $2}' "${OUT}/shares-anon.txt")
    if [[ ${#SHARES[@]} -eq 0 ]]; then
      warn "no readable shares for an anonymous session"
    fi
  else
    warn "no anonymous share listing (null session refused — try enum4linux with creds)"
  fi
else
  warn "smbclient not installed — skipping share enumeration"
fi

# --- 4) enum4linux(-ng) deep pass --------------------------------------------
if have enum4linux-ng; then
  info "enum4linux-ng -A (deep pass, takes a moment)"
  enum4linux-ng -A "${TARGET_IP}" 2>/dev/null | tee "${OUT}/enum4linux.txt" || true
elif have enum4linux; then
  info "enum4linux -a (deep pass, takes a moment)"
  enum4linux -a "${TARGET_IP}" 2>/dev/null | tee "${OUT}/enum4linux.txt" || true
else
  warn "no enum4linux(-ng) — 'apt install enum4linux-ng' for users/groups/policy data"
fi

# --- 5) nmap SMB NSE (OS discovery + dialects) --------------------------------
if have nmap; then
  info "nmap NSE: smb-os-discovery, smb-protocols"
  nmap -sT -p 139,445 --script smb-os-discovery,smb-protocols \
       -oN "${OUT}/nmap-smb.txt" "${TARGET_IP}" >/dev/null 2>&1 \
    && grep -E 'smb-os-discovery|smb-protocols|OS:|Workgroup|Message signing' "${OUT}/nmap-smb.txt" \
    || warn "nmap SMB NSE pass produced nothing"
else
  warn "nmap not installed — skipping NSE pass"
fi

echo
ok "smb-enum artifacts in ${OUT}/"
echo "${OUT}" > "${LOGS_DIR}/last-smb-enum-dir"
