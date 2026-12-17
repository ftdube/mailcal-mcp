#!/usr/bin/env bash
# BRD: NFR-CI-8 (verified by scripts/test-checks.sh)
#
# Traceability: every requirement ID in BRD.md carries a marker at what
# verifies it, or is named in an open issue (unbuilt work). Markers must be
# well formed and name IDs that exist.
#
# Usage: ci-brd.sh [--root DIR] [--issues-file FILE]
#   --issues-file reads a JSON array shaped like GitHub's issues API instead of
#   calling it, so the negative tests run offline.
set -euo pipefail

root=.
issues_file=
while [ $# -gt 0 ]; do
  case $1 in
    --root) root=$2; shift 2 ;;
    --issues-file) issues_file=$2; shift 2 ;;
    *) echo "usage: $0 [--root DIR] [--issues-file FILE]" >&2; exit 2 ;;
  esac
done

err=0
fail() { echo "::error::$*"; err=1; }
id_re='N?FR-[A-Z]+-[0-9]+'

[ -f "$root/BRD.md" ] || { echo "::error::no BRD.md in $root"; exit 1; }
ids=$(grep -oE "^\| $id_re \|" "$root/BRD.md" | awk '{print $2}' | sort || true)
[ -n "$ids" ] || { echo "::error::no requirement IDs parsed from BRD.md"; exit 1; }
for d in $(printf '%s\n' "$ids" | uniq -d); do fail "BRD.md defines $d more than once"; done
ids=$(printf '%s\n' "$ids" | sort -u)

# Marker lines: a whole-line comment starting `//` or `#`, then `BRD:`.
# Fixtures and BRD.md itself are excluded: they describe markers, not verify.
marked=
while IFS= read -r hit; do
  file=${hit%%:*}; rest=${hit#*:}; line=${rest%%:*}; text=${rest#*:}
  if ! printf '%s\n' "$text" | grep -qE "^[[:space:]]*(//|#)[[:space:]]*BRD: $id_re(, $id_re)*( \(verified by [^)]+\))?[[:space:]]*$"; then
    fail "$file:$line: malformed BRD marker"
    continue
  fi
  for id in $(printf '%s\n' "${text%%(*}" | grep -oE "$id_re"); do
    if printf '%s\n' "$ids" | grep -qx "$id"; then
      marked="$marked$id"$'\n'
    else
      fail "$file:$line: marker names $id, which BRD.md does not define"
    fi
  done
done < <(cd "$root" && find . -type f -not -path './.git/*' -not -path './scripts/testdata/*' -not -name BRD.md -print0 \
  | xargs -0 grep -nIE '^[[:space:]]*(//|#)[[:space:]]*BRD:' 2>/dev/null | sed 's|^\./||' || true)
marked=$(printf '%s' "$marked" | sort -u)

if [ -n "$issues_file" ]; then
  issues=$(cat "$issues_file")
else
  repo=${GITHUB_REPOSITORY:-$(gh repo view --json nameWithOwner -q .nameWithOwner)}
  issues=$(gh api --paginate "repos/$repo/issues?state=open&per_page=100" --jq '.[]' | jq -s .)
fi
# Issues only (the API mixes in pull requests), opened by the owner or a
# collaborator, so an outside author cannot excuse an unbuilt requirement.
tracked=$(printf '%s' "$issues" | jq -r '.[]
  | select(.pull_request == null)
  | select(.author_association == "OWNER" or .author_association == "MEMBER" or .author_association == "COLLABORATOR")
  | (.title // "") + "\n" + (.body // "")' | grep -oE "$id_re" | sort -u || true)

both=
for id in $ids; do
  m=0; t=0
  printf '%s\n' "$marked" | grep -qx "$id" && m=1
  printf '%s\n' "$tracked" | grep -qx "$id" && t=1
  if [ $m -eq 0 ] && [ $t -eq 0 ]; then fail "$id has no BRD marker and no open issue names it"; fi
  if [ $m -eq 1 ] && [ $t -eq 1 ]; then both="$both- \`$id\`"$'\n'; fi
done

if [ -n "$both" ]; then
  out=${GITHUB_STEP_SUMMARY:-/dev/stdout}
  { echo "### Marked and still named in an open issue"; echo; printf '%s' "$both"; } >> "$out"
fi

total=$(printf '%s\n' "$ids" | wc -l | tr -d ' ')
nmarked=$(printf '%s' "$marked" | grep -c . || true)
[ $err -eq 0 ] && echo "$total requirements: $nmarked marked, the rest tracked in open issues"
exit $err
