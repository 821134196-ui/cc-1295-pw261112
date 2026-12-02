"""dir-retire: reference-safe directory retirement tool.

The package turns a retirement request (files + shared blocks + active
snapshots + deletion deadline) into a readable plan, executes only the
reference-proven releasable intervals on a real disk image file, and emits
tamper-evident verification credentials (per-interval receipts or a
whole-disk certificate).
"""

__version__ = "1.0.0"
TOOL_NAME = "dir-retire"
