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
docker export "$tmp_id" | tar -tf - > "$tmp/files"
if grep -qE '^(\./)?(usr/)?bin/(ba|da|a)?sh$' "$tmp/files"; then fail "image contains a shell"; fi

docker cp "$tmp_id:/mailcal-mcp" "$tmp/mailcal-mcp"
info=$(go version -m "$tmp/mailcal-mcp")
printf '%s\n' "$info" | grep -qE '^[[:space:]]+build[[:space:]]+CGO_ENABLED=0$' || fail "binary not built with CGO_ENABLED=0"
printf '%s\n' "$info" | grep -qE '^[[:space:]]+build[[:space:]]+-trimpath=true$' || fail "binary not built with -trimpath"
printf '%s\n' "$info" | grep -qE '^[[:space:]]+build[[:space:]]+-ldflags=.*-s -w' || fail "binary not built with -ldflags \"-s -w\""

[ $err -eq 0 ] && echo "image runs as $user, has no shell, binary static and trimmed"
exit $err
