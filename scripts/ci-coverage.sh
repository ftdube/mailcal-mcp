#!/usr/bin/env bash
# Statement coverage of each named package is at least MIN percent (NFR-CI-5),
# read from a `go test -coverprofile` file. A named package with no coverage
# data fails: it means the package is missing or untested, not exempt.
#
# Usage: MIN=90 ci-coverage.sh PROFILE PACKAGE_DIR...   (e.g. internal/redact)
set -euo pipefail

profile=${1:?usage: $0 PROFILE PACKAGE_DIR...}
shift
[ $# -gt 0 ] || { echo "::error::no packages named"; exit 2; }
min=${MIN:-90}

[ -s "$profile" ] || { echo "::error::empty coverage profile $profile"; exit 1; }
grep -q '^mode: ' "$profile" || { echo "::error::$profile is not a coverage profile"; exit 1; }

err=0
for pkg in "$@"; do
  # Blocks of files directly in the package (not subpackages). A block listed
  # more than once counts as covered if any listing ran it.
  pct=$(awk -v pkg="$pkg" '
    NR == 1 { next }
    {
      split($1, p, ":"); dir = p[1]; sub(/\/[^\/]+$/, "", dir)
      if (dir != pkg && substr(dir, length(dir) - length(pkg)) != "/" pkg) next
      stmts[$1] = $2; if ($3 > 0) hit[$1] = 1
    }
    END {
      for (b in stmts) { total += stmts[b]; if (b in hit) covered += stmts[b] }
      if (total == 0) print "none"; else printf "%.1f\n", 100 * covered / total
    }' "$profile")
  if [ "$pct" = none ]; then
    echo "::error::$pkg: no coverage data"; err=1
  elif awk -v p="$pct" -v m="$min" 'BEGIN { exit !(p < m) }'; then
    echo "::error::$pkg: $pct% statement coverage, below $min%"; err=1
  else
    echo "$pkg: $pct%"
  fi
done
exit $err
