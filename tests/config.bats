#!/usr/bin/env bats
# Config-resolution tests: env wins over lab.conf; defaults are sane.

setup() { load helpers; }

@test "derive_net maps an IP to its /24" {
  run libbash "derive_net 192.168.56.101"
  [ "$status" -eq 0 ]
  [ "$output" = "192.168.56.0/24" ]
}

@test "derive_net maps a 10.x IP to its /24" {
  run libbash "derive_net 10.20.30.40"
  [ "$output" = "10.20.30.0/24" ]
}

@test "resolve_target keeps an explicitly set TARGET_IP" {
  run libbash "TARGET_IP=192.168.56.101; LAB_IFACE=eth0; resolve_target; echo \$TARGET_IP"
  [ "$status" -eq 0 ]
  [[ "$output" == *"192.168.56.101"* ]]
}

@test "resolve_target derives LAB_NET from the target" {
  run libbash "TARGET_IP=192.168.56.101; LAB_IFACE=eth0; resolve_target; echo \$LAB_NET"
  [ "$status" -eq 0 ]
  [[ "$output" == *"192.168.56.0/24"* ]]
}

@test "resolve_target defaults HOME_NET to LAB_NET" {
  run libbash "TARGET_IP=192.168.56.101; LAB_IFACE=eth0; resolve_target; echo \$HOME_NET"
  [ "$status" -eq 0 ]
  [[ "$output" == *"192.168.56.0/24"* ]]
}

@test "lab.conf exists and is syntactically valid bash" {
  run bash -n "${REPO_ROOT}/lab.conf"
  [ "$status" -eq 0 ]
}

@test "environment overrides lab.conf (TARGET_IP)" {
  run bash -c "TARGET_IP=10.1.2.3 bash -c 'source \"${LIB}\"; echo \$TARGET_IP'"
  [ "$status" -eq 0 ]
  [[ "$output" == *"10.1.2.3"* ]]
}
