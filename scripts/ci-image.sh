#!/usr/bin/env bash
# Inspect a built image: it runs as 65532:65532 with no shell and no executable
# but its two binaries (NFR-BLD-2), each built static and trimmed (NFR-BLD-1).
#
# Usage: ci-image.sh IMAGE   (needs docker and go)
set -euo pipefail

image=${1:?usage: $0 IMAGE}
err=0
fail() { echo "::error::$*"; err=1; }

user=$(docker image inspect --format '{{.Config.User}}' "$image")
[ "$user" = 65532:65532 ] || fail "image user is '$user', not 65532:65532"

tmp=$(mktemp -d)
tmp_id=
trap 'rm -rf "$tmp"; docker rm -f "$tmp_id" >/dev/null 2>&1 || true' EXIT
tmp_id=$(docker create "$image")
mkdir "$tmp/root"
# dev/ holds device nodes an unprivileged tar cannot create; nothing there runs.
docker export "$tmp_id" | tar -xf - -C "$tmp/root" --exclude='dev/*' --no-same-owner
bins="mailcal-mcp mailcal-mcp-pages"
for b in $bins; do
  [ -f "$tmp/root/$b" ] || { echo "::error::/$b not found in the image"; exit 1; }
done
# No shell, and nothing else to run either: a shell, like any interpreter a
# script would need, is an ELF binary, so the two binaries must be the only ones.
# Permission bits prove nothing here: export marks plain files executable.
extra=
while IFS= read -r -d '' f; do
  case " $bins " in *" ${f#"$tmp/root/"} "*) continue ;; esac
  [ "$(od -An -tx1 -N4 "$f" | tr -d ' \n')" = 7f454c46 ] && extra="$extra ${f#"$tmp/root/"}"
done < <(find "$tmp/root" -type f -print0)
[ -z "$extra" ] || fail "image holds executables besides its two binaries:$extra"

for b in $bins; do
  info=$(go version -m "$tmp/root/$b")
  printf '%s\n' "$info" | grep -qE '^[[:space:]]+build[[:space:]]+CGO_ENABLED=0$' || fail "$b not built with CGO_ENABLED=0"
  printf '%s\n' "$info" | grep -qE '^[[:space:]]+build[[:space:]]+-trimpath=true$' || fail "$b not built with -trimpath"
  # -trimpath keeps -ldflags out of the build info (it may hold paths), so the
  # effect of -s is checked instead: a stripped binary has no symbol table.
  if go tool nm "$tmp/root/$b" > /dev/null 2>&1; then fail "$b has a symbol table: not built with -ldflags \"-s -w\""; fi
done

[ $err -eq 0 ] && echo "image runs as $user, has no shell, both binaries static and trimmed"
exit $err
