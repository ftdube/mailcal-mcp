#!/usr/bin/env bash
# BRD: NFR-SUP-4 (verified by scripts/test-checks.sh)
#
# Every Dockerfile FROM is pinned by digest and every workflow action by a
# full commit SHA, so a moved tag cannot change what builds or runs.
#
# Usage: ci-pins.sh [--root DIR]
set -euo pipefail

root=.
[ "${1:-}" = --root ] && root=$2
cd "$root"

err=0
checked=0
fail() { echo "::error::$*"; err=1; }

for df in $(find . -name 'Dockerfile*' -not -path './.git/*' -not -path './scripts/testdata/*' | sed 's|^\./||'); do
  stages=$(grep -iE '^[[:space:]]*FROM[[:space:]]' "$df" | awk 'tolower($(NF-1)) == "as" { print $NF }' || true)
  while IFS=: read -r line text; do
    image=$(printf '%s\n' "$text" | awk '{for (i = 2; i <= NF; i++) if ($i !~ /^--/) { print $i; exit }}')
    checked=$((checked + 1))
    if [ "$image" = scratch ] || printf '%s\n' "$stages" | grep -qx "$image"; then continue; fi
    printf '%s\n' "$image" | grep -qE '@sha256:[0-9a-f]{64}$' || fail "$df:$line: $image is not pinned by digest"
  done < <(grep -niE '^[[:space:]]*FROM[[:space:]]' "$df" || true)
done

for wf in $(find .github/workflows -name '*.y*ml' 2>/dev/null); do
  while IFS=: read -r line ref; do
    checked=$((checked + 1))
    case $ref in
      ./*) ;;
      docker://*) printf '%s\n' "$ref" | grep -qE '@sha256:[0-9a-f]{64}$' || fail "$wf:$line: $ref is not pinned by digest" ;;
      *) printf '%s\n' "$ref" | grep -qE '^[^@[:space:]]+@[0-9a-f]{40}$' || fail "$wf:$line: $ref is not pinned by commit SHA" ;;
    esac
  done < <(grep -nE '^[[:space:]-]*uses:' "$wf" | sed -E 's/^([0-9]+):[[:space:]-]*uses:[[:space:]]*["'\'']?([^"'\''[:space:]#]+).*/\1:\2/' || true)
done

[ $checked -gt 0 ] || { echo "::error::no FROM line or workflow action found"; exit 1; }
[ $err -eq 0 ] && echo "$checked references pinned"
exit $err
