#!/usr/bin/env bash
# BRD: NFR-SUP-3
# Assert that go.mod's toolchain, the Dockerfile's builder image and the go
# running this CI job are one version. Call from every job that sets up go: a
# guard in one job leaves the others free to drift and still report green.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

# `|| true`: under pipefail a non-matching grep would abort before the explicit
# "could not parse" errors below.
mod=$(sed -nE 's/^toolchain go([0-9.]+)$/\1/p' "$root/go.mod" || true)
docker=$(grep -oE '^[[:space:]]*FROM[[:space:]]+(--[^[:space:]]+[[:space:]]+)*([^[:space:]]+/)?golang:[0-9]+\.[0-9]+\.[0-9]+' "$root/Dockerfile" | sed 's/.*://' | sort -u || true)
have=$(go env GOVERSION | sed 's/^go//')

[ -n "$mod" ] || { echo "::error::no 'toolchain goX.Y.Z' line in go.mod"; exit 1; }
[ -n "$docker" ] || { echo "::error::no 'FROM golang:X.Y.Z' line in Dockerfile"; exit 1; }
if [ "$(printf '%s\n' "$docker" | wc -l | tr -d ' ')" -ne 1 ]; then
  echo "::error::Dockerfile stages disagree on the go version: $(echo "$docker" | tr '\n' ' ')"
  exit 1
fi
if [ "$mod" != "$docker" ] || [ "$mod" != "$have" ]; then
  echo "::error::go versions differ: go.mod toolchain $mod, Dockerfile $docker, this job $have"
  exit 1
fi
echo "go $have matches go.mod and the Dockerfile"
