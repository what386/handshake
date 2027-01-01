#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
preset="${1:-debug}"
cmake --preset "$preset"
cmake --build --preset "$preset" --parallel
ctest --preset "$preset"
