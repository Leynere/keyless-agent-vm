#!/usr/bin/env bash
# Runs each fuzz target of the module for the time given (20s by default): go test takes one at a time.
set -euo pipefail
time="${1:-20s}"
count=0
for package in $(go list ./...); do
  while read -r target; do
    echo "== $package $target ($time)"
    # Go spends up to 60s making each new input smaller, by default: the whole run would go there, testing nothing new.
    if ! go test "$package" -run '^$' -fuzz "^$target\$" -fuzztime "$time" -fuzzminimizetime 1x; then
      # Go only names the file of the input that failed, and a runner is thrown away: its content goes in the log.
      folder="$(go list -f '{{.Dir}}' "$package")/testdata/fuzz/$target"
      if [ -d "$folder" ]; then
        (cd "$folder" && git ls-files --others . | while read -r input; do echo "== $folder/$input"; cat "$input"; done)
      fi
      exit 1
    fi
    count=$((count + 1))
  done < <(go test "$package" -list '^Fuzz' | grep '^Fuzz' || true)
done
[ "$count" -gt 0 ] || { echo "no fuzz target found" >&2; exit 1; }
echo "$count fuzz targets ran"
