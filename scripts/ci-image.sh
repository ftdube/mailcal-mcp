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
docker export "$tmp_id" | tar -tvf - > "$tmp/files"
# No shell, and nothing else to run either: the only executable regular file
# allowed is the server itself, which catches every shell, not a list of names.
extra=$(awk '$1 ~ /^-/ && $1 ~ /x/ { print $NF }' "$tmp/files" | grep -vxE '(\./)?mailcal-mcp' || true)
[ -z "$extra" ] || fail "image holds executables besides the server: $(echo $extra)"

docker cp "$tmp_id:/mailcal-mcp" "$tmp/mailcal-mcp"
info=$(go version -m "$tmp/mailcal-mcp")
printf '%s\n' "$info" | grep -qE '^[[:space:]]+build[[:space:]]+CGO_ENABLED=0$' || fail "binary not built with CGO_ENABLED=0"
printf '%s\n' "$info" | grep -qE '^[[:space:]]+build[[:space:]]+-trimpath=true$' || fail "binary not built with -trimpath"
# -trimpath keeps -ldflags out of the build info (it may hold paths), so the
# effect of -s is checked instead: a stripped binary has no symbol table.
if go tool nm "$tmp/mailcal-mcp" > /dev/null 2>&1; then fail "binary has a symbol table: not built with -ldflags \"-s -w\""; fi

[ $err -eq 0 ] && echo "image runs as $user, has no shell, binary static and trimmed"
exit $err
