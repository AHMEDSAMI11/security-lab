#!/usr/bin/env bats
# The GUI server boots and its API behaves. Everything runs against a throwaway
# COPY of the repo, so the tests never touch the real lab.conf/scope.txt.
# Stdlib only: needs python3 + curl (both present on Kali and GH runners).

REPO_ROOT="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"

setup_file() {
  GUI_TMP="$(mktemp -d)"
  cp -r "${REPO_ROOT}/." "$GUI_TMP/"
  rm -rf "$GUI_TMP/.git" "$GUI_TMP/__pycache__"
  # Hermetic start: no matter what lab.conf the local user has, the copy
  # begins unconfigured.
  cat > "$GUI_TMP/lab.conf" <<'EOF'
LAB_IFACE="${LAB_IFACE:-}"
TARGET_IP="${TARGET_IP:-}"
LAB_NET="${LAB_NET:-}"
SCOPE_FILE="${SCOPE_FILE:-scope.txt}"
ASSUME_YES="${ASSUME_YES:-0}"
ALLOW_NONLAB="${ALLOW_NONLAB:-0}"
EOF
  printf '# empty scope\n' > "$GUI_TMP/scope.txt"
  GUI_PORT=$((21000 + RANDOM % 20000))
  cd "$GUI_TMP" || return 1
  # Direct background job: stdio fully detached so bats never waits on it.
  python3 gui/serve.py --port "$GUI_PORT" </dev/null >/dev/null 2>&1 &
  GUI_PID=$!
  disown "$GUI_PID" 2>/dev/null || true
  cd "$REPO_ROOT" || return 1
  echo "$GUI_PID" > "$GUI_TMP/server.pid"
  for _ in $(seq 1 40); do
    if curl -fsS "http://127.0.0.1:$GUI_PORT/api/state" >/dev/null 2>&1; then break; fi
    sleep 0.25
  done
  export GUI_URL="http://127.0.0.1:$GUI_PORT"
  export GUI_TMP="$GUI_TMP"
}

teardown_file() {
  if [ -n "${GUI_PID:-}" ]; then
    kill "$GUI_PID" 2>/dev/null || true
    wait "$GUI_PID" 2>/dev/null || true
  fi
  rm -rf "$GUI_TMP"
}

pyget() {  # <url> <python-expr over d>
  curl -fsS "$1" | python3 -c "import json,sys; d=json.load(sys.stdin); print($2)"
}

@test "gui: serve.py compiles" {
  run python3 -m py_compile "$REPO_ROOT/gui/serve.py"
  [ "$status" -eq 0 ]
}

@test "gui: refuses to bind a non-loopback address without GUI_ALLOW_REMOTE" {
  run env -u GUI_ALLOW_REMOTE python3 "$REPO_ROOT/gui/serve.py" --host 0.0.0.0 --port 23001
  [ "$status" -ne 0 ]
  [[ "$output" == *"GUI_ALLOW_REMOTE"* ]]
}

@test "gui: dashboard HTML is served" {
  run curl -fsS "$GUI_URL/"
  [ "$status" -eq 0 ]
  [[ "$output" == *"security-lab"* ]]
  [[ "$output" == *"control room"* ]]
}

@test "gui: module catalog includes the new smb/ftp modules" {
  run pyget "$GUI_URL/api/modules" '[m["id"] for m in d["modules"]]'
  [ "$status" -eq 0 ]
  [[ "$output" == *"'smb-enum'"* ]]
  [[ "$output" == *"'ftp-enum'"* ]]
  [[ "$output" == *"'recon'"* ]]
}

@test "gui: state starts unconfigured (guard not OK)" {
  run pyget "$GUI_URL/api/state" 'd["guard"]["ok"]'
  [ "$output" = "False" ]
}

@test "gui: config editor saves a valid target and the guard turns OK" {
  run curl -fsS -X POST "$GUI_URL/api/config" -H 'Content-Type: application/json' \
      -d '{"file":"lab.conf","values":{"TARGET_IP":"192.168.56.101","LAB_NET":"192.168.56.0/24","LAB_IFACE":"lo"}}'
  [ "$status" -eq 0 ]
  grep -q 'TARGET_IP="${TARGET_IP:-192.168.56.101}"' "$GUI_TMP/lab.conf"
  run pyget "$GUI_URL/api/state" 'd["guard"]["ok"]'
  [ "$output" = "True" ]
}

@test "gui: config editor REJECTS a bad value without touching the file" {
  before="$(md5sum "$GUI_TMP/lab.conf" | cut -d' ' -f1)"
  run curl -s -o /dev/null -w '%{http_code}' -X POST "$GUI_URL/api/config" \
      -H 'Content-Type: application/json' \
      -d '{"file":"lab.conf","values":{"SSH_PORT":"not-a-number"}}'
  [ "$output" = "400" ]
  [ "$before" = "$(md5sum "$GUI_TMP/lab.conf" | cut -d' ' -f1)" ]
}

@test "gui: scope.txt editor saves entries" {
  run curl -fsS -X POST "$GUI_URL/api/config" -H 'Content-Type: application/json' \
      -d '{"file":"scope.txt","content":"# lab\n192.168.56.101\n"}'
  [ "$status" -eq 0 ]
  run pyget "$GUI_URL/api/state" 'd["scope"]["entries"]'
  [[ "$output" == *"192.168.56.101"* ]]
}

@test "gui: attack run WITHOUT the typed YES is refused" {
  run curl -s -X POST "$GUI_URL/api/run" -H 'Content-Type: application/json' \
      -d '{"module":"recon","params":{},"confirm":""}'
  [ "$status" -eq 0 ]
  [[ "$output" == *'"ok": false'* ]]
  [[ "$output" == *"YES"* ]]
}

@test "gui: unknown module is refused" {
  run curl -s -X POST "$GUI_URL/api/run" -H 'Content-Type: application/json' \
      -d '{"module":"attack-the-internet","params":{},"confirm":"YES"}'
  [[ "$output" == *"unknown module"* ]]
}

@test "gui: file viewer blocks path traversal" {
  run curl -s -o /dev/null -w '%{http_code}' \
      "$GUI_URL/api/file?path=logs/..%2f..%2flab.conf"
  [ "$output" = "403" ]
  run curl -s -o /dev/null -w '%{http_code}' \
      "$GUI_URL/api/file?path=%2e%2e%2flab.conf"
  [ "$output" = "403" ]
}

@test "gui: files listing endpoint works" {
  run curl -fsS "$GUI_URL/api/files?dir=logs"
  [ "$status" -eq 0 ]
  [[ "$output" == *'"items"'* ]]
}

@test "gui: detection endpoint reports suricata stopped" {
  run pyget "$GUI_URL/api/detect" 'd["running"]'
  [ "$output" = "False" ]
}

@test "gui: the copy keeps working scripts (bash -n sanity)" {
  run bash -n "$GUI_TMP/scripts/13-smb-enum.sh"
  [ "$status" -eq 0 ]
}
