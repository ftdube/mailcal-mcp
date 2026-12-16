#!/usr/bin/env bash
# Run every native fuzz target for a short smoke run. go test accepts one
# -fuzz target per package invocation, so targets are discovered and run singly.
set -euo pipefail

fuzztime=${FUZZTIME:-30s}
found=0
while IFS= read -r file; do
  dir=$(dirname "$file")
  for name in $(sed -nE 's/^func (Fuzz[A-Za-z0-9_]+)\(.*/\1/p' "$file"); do
    found=1
    echo "::group::$dir $name"
    go test -run='^$' -fuzz="^${name}\$" -fuzztime="$fuzztime" "./$dir"
    echo "::endgroup::"
  done
done < <(git ls-files '*_test.go')
[ "$found" -eq 1 ] || echo "no fuzz targets yet"
