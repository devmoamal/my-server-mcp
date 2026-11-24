"""Owner-only JSONL audit logger for executed MCP server actions."""

from __future__ import annotations

import json
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def write_audit_entry(
    log_path: str | None,
    *,
    tool: str,
    target: str,
    summary: str,
    risk_tier: str,
    allowed: bool,
    exit_code: int | None,
    duration_ms: int,
) -> None:
    """Append a structured audit record to log_path with 0600 permissions."""
    if not log_path:
        return

    path = Path(log_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    record: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tool": tool,
        "target": target,
        "summary": summary[:500],
        "risk_tier": risk_tier,
        "allowed": allowed,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
    }

    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    fd = os.open(path, flags, stat.S_IRUSR | stat.S_IWUSR)
    try:
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    finally:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
