#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Runs every native Go fuzz target in the module for FUZZTIME each.
set -euo pipefail
cd "$(dirname "$0")/.."

FUZZTIME="${FUZZTIME:-10s}"
# Go shrinks every input that reaches new code before it goes on, for up to 60
# seconds by default. For a slow target one such input uses the whole fuzz
# time. A limit in runs (10x) instead of time keeps the share spent on
# shrinking small on slow machines too. A failing input is shrunk with the same
# limit: raise it (for example FUZZMINIMIZETIME=30s) to get a smaller one.
FUZZMINIMIZETIME="${FUZZMINIMIZETIME:-10x}"
found=0

# Go sometimes fails a target with only "context deadline exceeded" when its
# fuzz time ends during an input. That is not a finding: run the target once
# more. A failing input, or a second failure, still fails.
run_target() {
  local log status=0
  log="$(mktemp)"
  go test "$1" -run '^$' -fuzz "^$2\$" -fuzztime "$FUZZTIME" -fuzzminimizetime "$FUZZMINIMIZETIME" 2>&1 | tee "$log" || status=$?
  if [ "$status" -ne 0 ] && grep -qE '^ +context deadline exceeded$' "$log" &&
    ! grep -qE 'Failing input|panic:|_test\.go:' "$log"; then
    echo "== retrying $2: the fuzz time ended during an input"
    status=0
    go test "$1" -run '^$' -fuzz "^$2\$" -fuzztime "$FUZZTIME" -fuzzminimizetime "$FUZZMINIMIZETIME" || status=$?
  fi
  rm -f "$log"
  return "$status"
}

for pkg in $(go list ./...); do
  dir="$(go list -f '{{.Dir}}' "$pkg")"
  for target in $(grep -hoE '^func (Fuzz[A-Za-z0-9_]*)\(' "$dir"/*_test.go 2>/dev/null | sed -E 's/^func (Fuzz[A-Za-z0-9_]*)\(/\1/' | sort -u); do
    found=1
    echo "== $pkg $target ($FUZZTIME)"
    run_target "$pkg" "$target"
  done
done
[ "$found" -eq 1 ] || echo "no fuzz targets found"
