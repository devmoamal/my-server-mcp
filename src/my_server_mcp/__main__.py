"""Direct script entry point so my-server-mcp runs without PYTHONPATH or pip install."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC_DIR = str(Path(__file__).resolve().parents[1])
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from my_server_mcp.server import main

if __name__ == "__main__":
    main()
