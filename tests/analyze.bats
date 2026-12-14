#!/usr/bin/env bats
# Analysis-pipeline tests against a committed fixture pcap.

setup() {
  load helpers
  FIXTURE="${REPO_ROOT}/tests/fixtures/sample.pcap"
  OUT="${REPO_ROOT}/analysis/$(basename "$FIXTURE").analysis.txt"
}
teardown() { rm -f "$OUT"; }

@test "fixture pcap exists" {
  [ -f "$FIXTURE" ]
}

@test "analyze produces an evidence file" {
  run bash "${REPO_ROOT}/scripts/05-analyze-pcap.sh" "$FIXTURE"
  [ "$status" -eq 0 ]
  [ -f "$OUT" ]
}

@test "analysis header records the source file and a sha256" {
  bash "${REPO_ROOT}/scripts/05-analyze-pcap.sh" "$FIXTURE" >/dev/null 2>&1
  run grep -i "sha256" "$OUT"
  [ "$status" -eq 0 ]
}

@test "analysis contains the required Wireshark filter sections" {
  bash "${REPO_ROOT}/scripts/05-analyze-pcap.sh" "$FIXTURE" >/dev/null 2>&1
  grep -q "tcp.port == 22" "$OUT"
  grep -q "arp" "$OUT"
}

@test "tshark decodes the fixture (if tshark present)" {
  command -v tshark >/dev/null || skip "tshark not installed"
  run bash "${REPO_ROOT}/scripts/05-analyze-pcap.sh" "$FIXTURE"
  [ "$status" -eq 0 ]
  run grep -q "Protocol hierarchy" "$OUT"
  [ "$status" -eq 0 ]
}

@test "analyze fails cleanly with no pcap" {
  run bash -c "cd /tmp && HOME=/tmp bash '${REPO_ROOT}/scripts/05-analyze-pcap.sh' /nonexistent.pcap"
  [ "$status" -ne 0 ]
}
