#!/usr/bin/env python3
"""Top-level launcher for the five-pillar kildall-frontier suite."""

from __future__ import annotations

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from kildall_suite.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
