#!/usr/bin/env bash
# BRD: NFR-SUP-1, FR-PROV-10 (verified by scripts/test-checks.sh)
# Every direct requirement in go.mod has a reasoned row in BRD.md Appendix A,
# and every row names a module go.mod requires (NFR-SUP-1).
#
# Usage: ci-modules.sh [--root DIR]
set -euo pipefail

root=.
[ "${1:-}" = --root ] && root=$2

[ -f "$root/go.mod" ] || { echo "::error::no go.mod in $root"; exit 1; }
[ -f "$root/BRD.md" ] || { echo "::error::no BRD.md in $root"; exit 1; }

# Direct requires, single-line or in a block; `// indirect` ones excluded.
required=$(awk '
  /^require[[:space:]]*\(/ { block=1; next }
  block && /^\)/ { block=0; next }
  /\/\/ indirect/ { next }
  block && NF >= 2 { print $1; next }
  /^require[[:space:]]+[^(]/ { print $2 }
' "$root/go.mod" | sort -u)

# Appendix A rows: | `module` | reason |
rows=$(awk '
  /^### Appendix A/ { in_a=1; next }
  in_a && /^#/ { in_a=0 }
  in_a && /^\|/ && !/^\| Module \|/ && !/^\|---/ { print }
' "$root/BRD.md")
[ -n "$rows" ] || { echo "::error::no module rows parsed from BRD.md Appendix A"; exit 1; }

err=0
listed=
while IFS= read -r row; do
  mod=$(printf '%s\n' "$row" | sed -nE 's/^\| `([^`]+)` \|.*/\1/p')
  reason=$(printf '%s\n' "$row" | awk -F'|' '{gsub(/^[ \t]+|[ \t]+$/, "", $3); print $3}')
  if [ -z "$mod" ]; then echo "::error::Appendix A row names no module: $row"; err=1; continue; fi
  [ -n "$reason" ] || { echo "::error::Appendix A row for $mod has no reason"; err=1; }
  listed="$listed$mod"$'\n'
done <<< "$rows"
listed=$(printf '%s' "$listed" | sort -u)

for m in $(comm -23 <(printf '%s\n' "$required" | sed '/^$/d') <(printf '%s\n' "$listed")); do
  echo "::error::go.mod requires $m, which BRD.md Appendix A does not list"; err=1
done
for m in $(comm -13 <(printf '%s\n' "$required" | sed '/^$/d') <(printf '%s\n' "$listed")); do
  echo "::error::BRD.md Appendix A lists $m, which go.mod does not require"; err=1
done
[ $err -eq 0 ] && echo "go.mod and Appendix A agree on $(printf '%s\n' "$listed" | wc -l | tr -d ' ') modules"
exit $err
