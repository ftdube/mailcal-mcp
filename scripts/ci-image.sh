#!/usr/bin/env bash
# Inspect a built image: it runs as 65532:65532 with no shell (NFR-BLD-2), and
# its binary was built static and trimmed (NFR-BLD-1).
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
[ -f "$tmp/root/mailcal-mcp" ] || { echo "::error::/mailcal-mcp not found in the image"; exit 1; }
# No shell, and nothing else to run either: a shell, like any interpreter a
# script would need, is an ELF binary, so the server must be the only one.
# Permission bits prove nothing here: export marks plain files executable.
extra=
while IFS= read -r -d '' f; do
  [ "$f" = "$tmp/root/mailcal-mcp" ] && continue
  [ "$(od -An -tx1 -N4 "$f" | tr -d ' \n')" = 7f454c46 ] && extra="$extra ${f#"$tmp/root/"}"
done < <(find "$tmp/root" -type f -print0)
[ -z "$extra" ] || fail "image holds executables besides the server:$extra"

info=$(go version -m "$tmp/root/mailcal-mcp")
printf '%s\n' "$info" | grep -qE '^[[:space:]]+build[[:space:]]+CGO_ENABLED=0$' || fail "binary not built with CGO_ENABLED=0"
printf '%s\n' "$info" | grep -qE '^[[:space:]]+build[[:space:]]+-trimpath=true$' || fail "binary not built with -trimpath"
# -trimpath keeps -ldflags out of the build info (it may hold paths), so the
# effect of -s is checked instead: a stripped binary has no symbol table.
if go tool nm "$tmp/root/mailcal-mcp" > /dev/null 2>&1; then fail "binary has a symbol table: not built with -ldflags \"-s -w\""; fi

[ $err -eq 0 ] && echo "image runs as $user, has no shell, binary static and trimmed"
exit $err
