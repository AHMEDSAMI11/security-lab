#!/usr/bin/env bash
# Shared helpers for the bats suite. Loaded with: load helpers

REPO_ROOT="$(cd "$(dirname "${BATS_TEST_FILENAME}")/.." && pwd)"
export REPO_ROOT

LIB="${REPO_ROOT}/scripts/lib.sh"
export LIB

# libbash "<snippet>"  — run a snippet with scripts/lib.sh sourced, isolated.
libbash() {
  bash -c "source '${LIB}'; $*"
}

# make_scope "<entries...>" — write a throwaway scope file, echo its path.
make_scope() {
  local f; f="$(mktemp)"
  printf '%s\n' "$@" > "$f"
  printf '%s' "$f"
}
