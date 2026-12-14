#!/usr/bin/env bats
# Tests for the reporting/detection extras: eve.json dashboard, Markdown -> HTML,
# the out-of-band ARP detector, and the exploit-module lister. All offline.

setup() { load helpers; }

@test "dashboard renders HTML + JSON from an eve.json fixture" {
  run bash -c "bash '${REPO_ROOT}/scripts/11-dashboard.sh' '${REPO_ROOT}/tests/fixtures/sample-eve.json'"
  [ "$status" -eq 0 ]
  html="$(ls -1t "${REPO_ROOT}"/reports/dashboard-*.html 2>/dev/null | head -1)"
  [ -n "$html" ]
  grep -q 'T1190' "$html"
  grep -q 'Signatures' "$html" || grep -qi 'signature' "$html"
  rm -f "${REPO_ROOT}"/reports/dashboard-*.html "${REPO_ROOT}"/reports/dashboard-*.json
}

@test "report-html renders standalone HTML from Markdown" {
  run bash -c "bash '${REPO_ROOT}/scripts/12-report-html.sh' '${REPO_ROOT}/reports/REPORT-TEMPLATE.md'"
  [ "$status" -eq 0 ]
  [ -f "${REPO_ROOT}/reports/REPORT-TEMPLATE.html" ]
  grep -q '<table>' "${REPO_ROOT}/reports/REPORT-TEMPLATE.html"
  rm -f "${REPO_ROOT}/reports/REPORT-TEMPLATE.html" "${REPO_ROOT}/reports/REPORT-TEMPLATE.pdf"
}

@test "detect-arp flags a poisoned capture and ignores a clean one" {
  run bash -c "GATEWAY_IP=192.168.56.1 bash '${REPO_ROOT}/scripts/detect-arp.sh' --parse '${REPO_ROOT}/tests/fixtures/arp-poison.txt' >/dev/null 2>&1"
  [ "$status" -eq 0 ]
  run bash -c "GATEWAY_IP=192.168.56.1 bash '${REPO_ROOT}/scripts/detect-arp.sh' --parse '${REPO_ROOT}/tests/fixtures/arp-clean.txt' >/dev/null 2>&1"
  [ "$status" -eq 3 ]
  rm -f "${REPO_ROOT}"/reports/arp-detect-*.txt
}

@test "exploit runner lists modules offline" {
  run bash -c "bash '${REPO_ROOT}/scripts/08-exploit.sh' list"
  [ "$status" -eq 0 ]
  [[ "$output" == *vsftpd_234_backdoor* ]]
}
