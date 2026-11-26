"""Tool registry and unified MCP dispatcher."""

from __future__ import annotations

from typing import Any

from ..config import ServerConfig
from ..sessions import SessionManager
from .exec_tools import EXEC_TOOLS, handle_exec
from .session_tools import SESSION_TOOLS, handle_session_tool
from .system_tools import SYSTEM_TOOLS, handle_system_tool

TOOLS = [*EXEC_TOOLS, *SESSION_TOOLS, *SYSTEM_TOOLS]


def dispatch_tool(
    name: str,
    arguments: dict[str, Any],
    cfg: ServerConfig,
    session_manager: SessionManager,
) -> dict[str, Any]:
    """Route an MCP tools/call invocation to the appropriate tool module."""
    if name == "server_exec":
        return handle_exec(arguments, cfg, use_sudo=False)
    if name == "server_sudo_exec":
        return handle_exec(arguments, cfg, use_sudo=True)
    if name.startswith("server_session_"):
        return handle_session_tool(name, arguments, cfg, session_manager)
    return handle_system_tool(name, arguments, cfg)
