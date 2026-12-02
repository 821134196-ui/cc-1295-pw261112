#!/usr/bin/env python3
"""Thin launcher so the tool can be run as `python3 /workspace/retire.py ...`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from retire.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
