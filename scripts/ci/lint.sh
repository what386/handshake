#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
shellcheck scripts/ci/*.sh scripts/release/*.sh
desktop-file-validate data/io.github.handshake.desktop
