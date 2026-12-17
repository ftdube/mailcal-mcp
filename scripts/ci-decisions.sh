#!/usr/bin/env bash
# BRD: NFR-CI-10 (verified by scripts/test-checks.sh)
#
# Decision records are append-only: files in decisions/ may be added, named
# YYYY-MM-DD-slug.md; the one change allowed to an existing file is appending
# a `Superseded by: <file>` line naming an existing, not-earlier record.
#
# Usage: ci-decisions.sh BASE [--root DIR]   (BASE: the commit to compare with)
set -euo pipefail

base=${1:?usage: $0 BASE [--root DIR]}
root=.
[ "${2:-}" = --root ] && root=$3
cd "$root"

# An unresolvable base would make the diff below empty and the check pass.
git cat-file -e "$base^{commit}" 2>/dev/null || { echo "::error::base $base is not a commit in this checkout"; exit 1; }

name_re='^decisions/[0-9]{4}-[0-9]{2}-[0-9]{2}-[a-z0-9]+(-[a-z0-9]+)*\.md$'
err=0
fail() { echo "::error::$*"; err=1; }

all=$(git ls-files decisions/)
[ -n "$all" ] || { echo "::error::no files in decisions/"; exit 1; }
for f in $all; do
  printf '%s\n' "$f" | grep -qE "$name_re" || fail "$f: name is not decisions/YYYY-MM-DD-slug.md"
done

# Captured first: a failing diff inside process substitution would go unnoticed.
changes=$(git diff --name-status -M "$base" HEAD -- decisions/)
while IFS=$'\t' read -r status a b; do
  [ -n "$status" ] || continue
  case $status in
    A) ;;
    M)
      old=$(git show "$base:$a")
      new=$(git show "HEAD:$a")
      # The old text must be an unchanged prefix of the new text.
      if [ "${new:0:${#old}}" != "$old" ]; then
        fail "$a: existing text changed; decisions are append-only"
        continue
      fi
      added=${new:${#old}}
      # One successor per record: a second line would make the history ambiguous.
      if [ "$(printf '%s\n' "$new" | grep -c '^Superseded by:' || true)" -gt 1 ]; then
        fail "$a: more than one 'Superseded by:' line"
        continue
      fi
      while IFS= read -r line; do
        [ -n "$line" ] || continue
        target=$(printf '%s\n' "$line" | sed -nE 's/^Superseded by: `?(decisions\/[^` ]+)`?$/\1/p')
        if [ -z "$target" ]; then
          fail "$a: appended line is not 'Superseded by: <file>': $line"
        elif ! git cat-file -e "HEAD:$target" 2>/dev/null; then
          fail "$a: superseded by $target, which does not exist"
        elif [ "$target" = "$a" ]; then
          fail "$a: a record cannot supersede itself"
        elif [[ $(basename "$target") < $(basename "$a") ]]; then
          fail "$a: superseded by $target, which is earlier"
        fi
      done <<< "$added"
      ;;
    D) fail "$a: decision deleted; decisions are append-only" ;;
    R*|C*) fail "$a -> $b: decision renamed or copied; decisions are append-only" ;;
    *) fail "$a: change of type $status; decisions are append-only" ;;
  esac
done <<< "$changes"

[ $err -eq 0 ] && echo "$(printf '%s\n' "$all" | wc -l | tr -d ' ') decision records, append-only since $(git rev-parse --short "$base")"
exit $err
