#!/usr/bin/env bats
# Lint tests: bash -n on everything, shellcheck on errors when available.

setup() { load helpers; }

@test "all shell scripts pass bash -n" {
  run bash -c "for f in '${REPO_ROOT}'/scripts/*.sh '${REPO_ROOT}'/suricata/*.sh; do bash -n \"\$f\" || { echo \"FAIL: \$f\"; exit 1; }; done"
  [ "$status" -eq 0 ]
}

@test "the Makefile parses" {
  run bash -c "cd '${REPO_ROOT}' && make -n help >/dev/null 2>&1"
  [ "$status" -eq 0 ]
}

@test "shellcheck reports no errors (skipped if absent)" {
  command -v shellcheck >/dev/null || skip "shellcheck not installed"
  run bash -c "shellcheck --severity=error --exclude=SC1091,SC1090 '${REPO_ROOT}'/scripts/*.sh"
  [ "$status" -eq 0 ]
}
