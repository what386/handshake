#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
stage="$(mktemp -d)"
trap 'rm -rf -- "$stage"' EXIT

scripts/ci/verify.sh release
cmake --install build/release --prefix "$stage"

mkdir -p dist
archive="handshake-linux-$(uname -m).tar.gz"
tar -C "$stage" -czf "dist/$archive" .
(
    cd dist
    sha256sum "$archive" > SHA256SUMS.txt
)
