#!/usr/bin/env bats
# Static sanity checks on the Suricata ruleset.

setup() {
  load helpers
  RULES="${REPO_ROOT}/suricata/local.rules"
}

@test "rules file exists" { [ -f "$RULES" ]; }

@test "at least 10 alert rules are present" {
  run bash -c "grep -cE '^alert ' '$RULES'"
  [ "$output" -ge 10 ]
}

@test "every SID is unique" {
  run bash -c "grep -oE 'sid:[0-9]+' '$RULES' | sort | uniq -d"
  [ -z "$output" ]
}

@test "every rule carries a MITRE technique tag" {
  total="$(grep -cE '^alert ' "$RULES")"
  tagged="$(grep -c 'mitre_technique_id' "$RULES")"
  [ "$total" -eq "$tagged" ]
}

@test "every rule carries a classtype" {
  total="$(grep -cE '^alert ' "$RULES")"
  ct="$(grep -c 'classtype' "$RULES")"
  [ "$total" -eq "$ct" ]
}

@test "most rules use \$HOME_NET as the protected side" {
  # ARP and a few bidirectional detections (reverse shell, meterpreter, DNS
  # tunneling) legitimately match on any/any; require >= 75% to use HOME_NET.
  total="$(grep -cE '^alert ' "$RULES")"
  hn="$(grep -c 'HOME_NET' "$RULES")"
  [ "$hn" -ge $(( total * 3 / 4 )) ]
}

@test "SIDs are in the local 1000001+ range" {
  run bash -c "grep -oE 'sid:[0-9]+' '$RULES' | cut -d: -f2 | sort -n | head -1"
  [ "$output" -ge 1000001 ]
}

@test "each rule ends with the sid;rev;) terminator" {
  total="$(grep -cE '^alert ' "$RULES")"
  term="$(grep -cE 'sid:[0-9]+; rev:[0-9]+;\)' "$RULES")"
  [ "$total" -eq "$term" ]
}

@test "the optional ARP rule is kept out of local.rules but exists separately" {
  # Suricata 7/8 reject `alert arp`; the rule lives in its own file so that
  # local.rules always compiles. scripts/detect-arp.sh covers it regardless.
  ! grep -qE '^alert arp ' "$RULES"
  [ -f "${REPO_ROOT}/suricata/local-arp.rules" ]
  grep -q 'sid:1000003' "${REPO_ROOT}/suricata/local-arp.rules"
}
