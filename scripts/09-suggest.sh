#!/usr/bin/env bash
# 09-suggest.sh :: turn the nmap scan into Exploit-DB suggestions (searchsploit).
# Purely local (searchsploit uses an on-disk database) — sends no packets.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

resolve_target
have searchsploit || die "searchsploit not installed (apt install exploitdb)"

LAST_NMAP="$(cat "${LOGS_DIR}/last-nmap-dir" 2>/dev/null || true)"
[[ -n "${LAST_NMAP}" && -f "${LAST_NMAP}/scan.txt" ]] || die "no nmap scan found — run 'make recon' first"

OUT="${LOGS_DIR}/searchsploit-$(timestamp).txt"
: > "${OUT}"
hdr "Exploit-DB suggestions from ${LAST_NMAP}/scan.txt"

# Kali's searchsploit varies: newer builds accept --disable-colour, older ones
# do not. Probe once and remember what works.
SS=(searchsploit)
if searchsploit -h 2>&1 | grep -q -- '--disable-colour'; then
  SS=(searchsploit --disable-colour)
fi

# Lines look like:  21/tcp open  ftp     vsftpd 2.3.4
awk -v OFS=' ' '/^[0-9]+\/(tcp|udp)/ && $2=="open" { prod=""; ver="";
     for (i=4;i<=NF;i++){ if ($i ~ /^[0-9]/ || ver!="") { ver=ver" "$i } else { prod=prod" "$i } }
     gsub(/^ +| +$/,"",prod); gsub(/^ +| +$/,"",ver);
     print $1, $3, prod, ver }' "${LAST_NMAP}/scan.txt" | sort -u |
while read -r port svc prod ver; do
  query="$(printf '%s %s' "${prod}" "${ver}" | sed 's/[[:space:]]*$//')"
  [[ -n "${prod}" ]] || continue
  {
    printf '\n==== %s %s :: %s ====\n' "${port}" "${svc}" "${query}"
    "${SS[@]}" "$query" 2>/dev/null | sed -n '1,25p' || true
  } | tee -a "${OUT}" || true
done

if [[ ! -s "${OUT}" ]]; then
  warn "no services with versions found in the scan"
fi
echo
ok "suggestions: ${OUT}"
info "look closer at one with: searchsploit -x <path from the table>"
