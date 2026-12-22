#!/usr/bin/env bash
# BRD: NFR-CI-12
#
# Run each check script against its fixtures in scripts/testdata/<check>/:
# a `pass-*` case must pass and a `fail-*` case must fail, so a check that
# stops catching what it exists for fails CI. Decision fixtures are git
# histories, so they are built here instead of committed.
#
# Usage: test-checks.sh [deploy]
#   deploy runs only ci-deploy.sh's and ci-deploy-pages.sh's fixtures, which
#   need kustomize, kubeconform and yq; the default runs every other check's.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
data=$here/testdata
bad=0
runs=0

expect() { # expect pass|fail NAME COMMAND...
  local want=$1 name=$2; shift 2
  runs=$((runs + 1))
  if "$@" > /tmp/check-out.$$ 2>&1; then got=pass; else got=fail; fi
  if [ "$got" = "$want" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name: expected $want, got $got"; sed 's/^/     /' /tmp/check-out.$$; bad=1
  fi
}

case_dirs() { find "$data/$1" -mindepth 1 -maxdepth 1 -type d | sort; }
want_of() { case $(basename "$1") in pass-*) echo pass ;; fail-*) echo fail ;; *) echo "bad fixture name $1" >&2; exit 2 ;; esac; }

if [ "${1:-}" = deploy ]; then
  expect pass deploy/base "$here/ci-deploy.sh" "$here/../deploy"
  for d in $(case_dirs deploy); do
    expect "$(want_of "$d")" "deploy/$(basename "$d")" "$here/ci-deploy.sh" "$d"
  done
  expect pass deploy-pages/base "$here/ci-deploy-pages.sh" "$here/../deploy/pages"
  for d in $(case_dirs deploy-pages); do
    expect "$(want_of "$d")" "deploy-pages/$(basename "$d")" "$here/ci-deploy-pages.sh" "$d"
  done
  rm -f /tmp/check-out.$$
  [ $bad -eq 0 ] && echo "$runs deploy check cases behave as expected"
  exit $bad
fi

for d in $(case_dirs brd); do
  expect "$(want_of "$d")" "brd/$(basename "$d")" "$here/ci-brd.sh" --root "$d" --issues-file "$d/issues.json"
done
for d in $(case_dirs modules); do
  expect "$(want_of "$d")" "modules/$(basename "$d")" "$here/ci-modules.sh" --root "$d"
done
for d in $(case_dirs coverage); do
  # shellcheck disable=SC2046 # one package per word
  expect "$(want_of "$d")" "coverage/$(basename "$d")" "$here/ci-coverage.sh" "$d/profile.txt" $(cat "$d/packages")
done
for d in $(case_dirs pins); do
  expect "$(want_of "$d")" "pins/$(basename "$d")" "$here/ci-pins.sh" --root "$d"
done

# Decisions: a base commit with two records, then one change per case.
decisions_case() { # decisions_case pass|fail NAME SHELL-SNIPPET
  local repo
  repo=$(mktemp -d)
  (
    cd "$repo"
    git init -q
    git config user.email test@example.invalid
    git config user.name test
    git config commit.gpgsign false
    mkdir decisions
    printf '# 2026-01-01: One\n\nBody.\n' > decisions/2026-01-01-one.md
    printf '# 2026-01-02: Two\n\nBody.\n' > decisions/2026-01-02-two.md
    git add . && git commit -qm base
    eval "$3"
    git add -A && git commit -qm change --allow-empty
  )
  expect "$1" "decisions/$2" "$here/ci-decisions.sh" "${4:-$(git -C "$repo" rev-parse HEAD~1)}" --root "$repo"
  rm -rf "$repo"
}
decisions_case pass add-record 'printf "# 2026-01-03: Three\n" > decisions/2026-01-03-three.md'
decisions_case pass superseded-by-later 'printf "# 2026-01-03: Three\n" > decisions/2026-01-03-three.md; printf "\nSuperseded by: decisions/2026-01-03-three.md\n" >> decisions/2026-01-01-one.md'
decisions_case fail edit-text 'sed -i.bak "s/Body/Changed/" decisions/2026-01-01-one.md && rm decisions/*.bak'
decisions_case fail delete 'git rm -q decisions/2026-01-02-two.md'
decisions_case fail rename 'git mv decisions/2026-01-02-two.md decisions/2026-01-02-deux.md'
decisions_case fail bad-name 'printf "x\n" > decisions/three.md'
decisions_case fail superseded-by-earlier 'printf "\nSuperseded by: decisions/2026-01-01-one.md\n" >> decisions/2026-01-02-two.md'
decisions_case fail superseded-by-itself 'printf "\nSuperseded by: decisions/2026-01-01-one.md\n" >> decisions/2026-01-01-one.md'
decisions_case fail superseded-twice 'printf "# 2026-01-03: Three\n" > decisions/2026-01-03-three.md; printf "# 2026-01-04: Four\n" > decisions/2026-01-04-four.md; printf "\nSuperseded by: decisions/2026-01-03-three.md\nSuperseded by: decisions/2026-01-04-four.md\n" >> decisions/2026-01-01-one.md'
decisions_case fail superseded-by-missing 'printf "\nSuperseded by: decisions/2026-02-01-none.md\n" >> decisions/2026-01-01-one.md'
decisions_case fail appended-other-text 'printf "\nAn afterthought.\n" >> decisions/2026-01-01-one.md'
decisions_case fail empty-directory 'git rm -q decisions/*.md'
decisions_case fail unknown-base 'true' 0000000000000000000000000000000000000000

# ci-fuzz.sh in a tree with no fuzz target: a pass without REQUIRE_TARGETS, a
# failure with it. No go command runs, since no target is found.
nofuzz=$(mktemp -d)
(cd "$nofuzz" && git init -q && printf 'package x\n' > x_test.go && git add x_test.go)
expect pass fuzz/no-targets-allowed env -C "$nofuzz" "$here/ci-fuzz.sh"
expect fail fuzz/no-targets-required env -C "$nofuzz" REQUIRE_TARGETS=1 "$here/ci-fuzz.sh"
rm -rf "$nofuzz"

rm -f /tmp/check-out.$$
[ $runs -gt 0 ] || { echo "no check fixtures found"; exit 1; }
[ $bad -eq 0 ] && echo "$runs check cases behave as expected"
exit $bad
