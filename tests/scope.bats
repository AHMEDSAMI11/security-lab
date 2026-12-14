#!/usr/bin/env bats
# Scope-allowlist tests: the second gate, on top of the RFC1918 guard.

setup() { load helpers; }

@test "in_scope matches a bare IP entry" {
  local f; f="$(make_scope 192.168.56.101)"
  run libbash "SCOPE_FILE='$f'; in_scope 192.168.56.101"
  rm -f "$f"
  [ "$status" -eq 0 ]
}

@test "in_scope matches a CIDR entry" {
  local f; f="$(make_scope 10.10.0.0/24)"
  run libbash "SCOPE_FILE='$f'; in_scope 10.10.0.7"
  rm -f "$f"
  [ "$status" -eq 0 ]
}

@test "in_scope does NOT match an unlisted host" {
  local f; f="$(make_scope 192.168.56.101)"
  run libbash "SCOPE_FILE='$f'; in_scope 192.168.56.99"
  rm -f "$f"
  [ "$status" -ne 0 ]
}

@test "comments and blanks are ignored" {
  local f; f="$(make_scope '# a comment' '' '192.168.56.101')"
  run libbash "SCOPE_FILE='$f'; in_scope 192.168.56.101"
  rm -f "$f"
  [ "$status" -eq 0 ]
}

@test "enforce_scope REFUSES an out-of-scope target" {
  local f; f="$(make_scope 192.168.56.101)"
  run libbash "SCOPE_FILE='$f'; enforce_scope 192.168.56.99"
  rm -f "$f"
  [ "$status" -ne 0 ]
  [[ "$output" == *"SCOPE REFUSAL"* ]]
}

@test "enforce_scope ALLOWS an in-scope target" {
  local f; f="$(make_scope 192.168.56.101)"
  run libbash "SCOPE_FILE='$f'; enforce_scope 192.168.56.101"
  rm -f "$f"
  [ "$status" -eq 0 ]
}

@test "confirm_action is skipped when ASSUME_YES=1" {
  run libbash "ASSUME_YES=1; TARGET_IP=192.168.56.101; confirm_action test"
  [ "$status" -eq 0 ]
}

@test "confirm_action REFUSES when non-interactive without ASSUME_YES" {
  run bash -c "source '${LIB}'; ASSUME_YES=0; TARGET_IP=192.168.56.101; confirm_action test </dev/null"
  [ "$status" -ne 0 ]
}
