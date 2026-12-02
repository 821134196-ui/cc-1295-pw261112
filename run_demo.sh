#!/usr/bin/env bash
# Run the full dir-retire demonstration (all invalidation experiments + credentials).
set -euo pipefail
cd "$(dirname "$0")"
exec python3 -m retire demo "$@"
