#!/usr/bin/env bats
# The SMB/FTP enumeration modules run end-to-end against STUB tools, so the
# logic (scope gate, share parsing, artifact files, creds extraction) is
# covered without any pentest tooling installed.

setup() {
  load helpers
  STUB="$(mktemp -d)"
  SCOPE="$(mktemp)"
  printf '192.168.56.101\n' > "$SCOPE"

  cat > "$STUB/nmap" <<'EOF'
#!/usr/bin/env bash
out=""
prev=""
for a in "$@"; do
  [ "$prev" = "-oN" ] && out="$a"
  prev="$a"
done
{
  echo "21/tcp open  ftp vsftpd 2.3.4"
  echo "ftp-anon: Anonymous FTP login allowed on 21"
} > "${out:-/dev/null}"
exit 0
EOF
  cat > "$STUB/smbclient" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  -L) printf 'Disk|tmp|Temporary files\nDisk|IPC$|IPC Service\n' ;;
  *)  printf '  .   D    0  Mon Jan  1 00:00 stub.txt\n' ;;
esac
exit 0
EOF
  cat > "$STUB/nmblookup" <<'EOF'
#!/usr/bin/env bash
printf 'querying 192.168.56.101 on 137\nMETASPLOITABLE<00>\n'
EOF
  cat > "$STUB/enum4linux-ng" <<'EOF'
#!/usr/bin/env bash
echo "stub enum4linux output"
EOF
  cat > "$STUB/hydra" <<'EOF'
#!/usr/bin/env bash
out=""
for a in "$@"; do case "$a" in *.log) out="$a";; esac; done
printf 'host: 192.168.56.101   login: msfadmin   password: msfadmin\n' > "$out"
EOF
  chmod +x "$STUB"/*
  export PATH="${STUB}:${PATH}"
  export TARGET_IP=192.168.56.101 LAB_NET=192.168.56.0/24 LAB_IFACE=lo
  export SCOPE_FILE="$SCOPE" ASSUME_YES=1
}

teardown() { rm -rf "$STUB" "$SCOPE"; }

@test "13-smb-enum: enumerates shares end-to-end (stub tools)" {
  run bash -c "bash '${REPO_ROOT}'/scripts/13-smb-enum.sh 2>&1"
  [ "$status" -eq 0 ]
  [[ "$output" == *"readable share: tmp"* ]]
  [[ "$output" == *"smb-enum artifacts in"* ]]
  dir="$(grep -oE '/[^ ]+/smb-enum-[0-9-]+' <<<"$output" | head -1)"
  [ -f "${dir}/shares-anon.txt" ]
  [ -f "${dir}/netbios.txt" ]
}

@test "13-smb-enum: REFUSES a target outside the scope file" {
  printf '192.168.57.0/24\n' > "$SCOPE"
  run bash -c "bash '${REPO_ROOT}'/scripts/13-smb-enum.sh 2>&1"
  [ "$status" -ne 0 ]
  [[ "$output" == *"SCOPE REFUSAL"* ]]
}

@test "14-ftp-enum: NSE pass produces artifacts (stub nmap)" {
  run bash -c "bash '${REPO_ROOT}'/scripts/14-ftp-enum.sh 2>&1"
  [ "$status" -eq 0 ]
  [[ "$output" == *"Anonymous FTP login allowed"* ]]
  [[ "$output" == *"ftp-enum artifacts in"* ]]
  [[ "$output" == *"brute force skipped"* ]]
  dir="$(grep -oE '/[^ ]+/ftp-enum-[0-9-]+' <<<"$output" | head -1)"
  [ -f "${dir}/nmap-ftp.txt" ]
}

@test "14-ftp-enum BRUTE=1: hydra stage recovers credentials (stub hydra)" {
  run bash -c "BRUTE=1 bash '${REPO_ROOT}'/scripts/14-ftp-enum.sh 2>&1"
  [ "$status" -eq 0 ]
  [[ "$output" == *"credentials recovered"* ]]
  [[ "$output" == *"msfadmin"* ]]
  dir="$(grep -oE '/[^ ]+/ftp-enum-[0-9-]+' <<<"$output" | head -1)"
  [ -f "${dir}/hydra-ftp.log" ]
}

@test "14-ftp-enum: REFUSES a public target (RFC1918 guard)" {
  printf '8.8.8.8\n' > "$SCOPE"
  run bash -c "TARGET_IP=8.8.8.8 bash '${REPO_ROOT}'/scripts/14-ftp-enum.sh 2>&1"
  [ "$status" -ne 0 ]
  [[ "$output" == *"SAFETY REFUSAL"* ]]
}
