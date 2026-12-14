#!/usr/bin/env bats
# Safety-guard tests: the core promise that attacks stay inside the lab.

setup() { load helpers; }

@test "_ip_in_cidr: address inside /24" {
  run libbash "_ip_in_cidr 192.168.56.101 192.168.56.0/24"
  [ "$status" -eq 0 ]
}

@test "_ip_in_cidr: boundary .0 and .255 are inside /24" {
  run libbash "_ip_in_cidr 192.168.56.0 192.168.56.0/24 && _ip_in_cidr 192.168.56.255 192.168.56.0/24"
  [ "$status" -eq 0 ]
}

@test "_ip_in_cidr: address outside /24" {
  run libbash "_ip_in_cidr 192.168.57.1 192.168.56.0/24"
  [ "$status" -ne 0 ]
}

@test "guard allows a private target inside LAB_NET" {
  run libbash "LAB_NET=192.168.56.0/24; require_lab_target 192.168.56.101"
  [ "$status" -eq 0 ]
}

@test "guard allows a 10/8 target" {
  run libbash "LAB_NET=10.0.0.0/8; require_lab_target 10.4.5.6"
  [ "$status" -eq 0 ]
}

@test "guard REFUSES a public target" {
  run libbash "LAB_NET=192.168.56.0/24; require_lab_target 8.8.8.8"
  [ "$status" -ne 0 ]
}

@test "guard REFUSES a private host outside LAB_NET" {
  run libbash "LAB_NET=192.168.56.0/24; require_lab_target 10.0.0.5"
  [ "$status" -ne 0 ]
}

@test "guard REFUSES a public host even if LAB_NET wraps it" {
  run libbash "LAB_NET=8.8.8.0/24; require_lab_target 8.8.8.8"
  [ "$status" -ne 0 ]
}

@test "ALLOW_NONLAB=1 overrides the guard" {
  run libbash "ALLOW_NONLAB=1; LAB_NET=192.168.56.0/24; require_lab_target 8.8.8.8"
  [ "$status" -eq 0 ]
}
