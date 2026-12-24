#!/usr/bin/env bash
# Runs each fuzz target of the module for the time given (20s by default): go test takes one at a time.
set -euo pipefail
time="${1:-20s}"
count=0
for package in $(go list ./...); do
  while read -r target; do
    echo "== $package $target ($time)"
    go test "$package" -run '^$' -fuzz "^$target\$" -fuzztime "$time"
    count=$((count + 1))
  done < <(go test "$package" -list '^Fuzz' | grep '^Fuzz' || true)
done
[ "$count" -gt 0 ] || { echo "no fuzz target found" >&2; exit 1; }
echo "$count fuzz targets ran"
