#!/usr/bin/env bash
# Run the stdlib unittest suite.
set -euo pipefail
cd "$(dirname "$0")"
exec python3 -m unittest discover -s tests -p "test_*.py" "$@"
