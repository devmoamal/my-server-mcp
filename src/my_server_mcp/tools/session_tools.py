"""Persistent interactive SSH PTY session tools."""

from __future__ import annotations

import json
from typing import Any

from ..config import ServerConfig
from ..policy import evaluate_command
from ..sessions import SessionManager
from .exec_tools import audit_call, make_tool, text_result

SESSION_TOOLS = [
    make_tool(
        "server_session_start",
        "Start a persistent interactive PTY SSH session and return its session_id.",
        {
            "command": {"type": "string", "description": "Optional long-running command (defaults to interactive shell)."},
            "cwd": {"type": "string", "description": "Optional initial working directory."},
            "wait_ms": {"type": "integer", "default": 800},
            "confirm": {"type": "boolean", "default": False},
        },
    ),
    make_tool(
        "server_session_write",
        "Send a command or input to a running SSH session and return output.",
        {
            "session_id": {"type": "string"},
            "input": {"type": "string"},
            "append_newline": {"type": "boolean", "default": True},
            "wait_ms": {"type": "integer", "default": 1000},
            "confirm": {"type": "boolean", "default": False},
        },
        ["session_id", "input"],
    ),
    make_tool(
        "server_session_read",
        "Read newly buffered output from a running SSH session.",
        {"session_id": {"type": "string"}, "wait_ms": {"type": "integer", "default": 500}},
        ["session_id"],
    ),
    make_tool("server_session_list", "List active or recently exited SSH sessions."),
    make_tool("server_session_close", "Terminate and clean up an SSH session.", {"session_id": {"type": "string"}}, ["session_id"]),
]


def handle_session_tool(name: str, arguments: dict[str, Any], cfg: ServerConfig, manager: SessionManager) -> dict[str, Any]:
    """Dispatch persistent PTY session lifecycle and I/O calls."""
    if name == "server_session_start":
        command = arguments.get("command")
        if command:
            decision = evaluate_command(str(command), cfg.policy_mode, cfg.max_command_chars, confirm=bool(arguments.get("confirm", False)))
            if not decision.allowed:
                audit_call(cfg, tool=name, summary=str(command), risk_tier=decision.risk_tier, allowed=False)
                return text_result(decision.reason, is_error=True)
        elif cfg.policy_mode == "readonly":
            return text_result("Blocked by SERVER_POLICY_MODE=readonly: interactive shell", is_error=True)

        session, output = manager.start(cfg, command=command, cwd=arguments.get("cwd"), wait_ms=int(arguments.get("wait_ms", 800)))
        audit_call(cfg, tool=name, summary=session.command, risk_tier="medium", allowed=True)
        return text_result(f"session_id: {session.session_id}\nalive: {session.is_alive()}\noutput:\n{output.rstrip()}")

    if name == "server_session_write":
        session_id, data = arguments.get("session_id"), arguments.get("input")
        if not isinstance(session_id, str) or not isinstance(data, str):
            return text_result("'session_id' and 'input' are required", is_error=True)
        decision = evaluate_command(data, cfg.policy_mode, cfg.max_command_chars, confirm=bool(arguments.get("confirm", False)))
        if not decision.allowed:
            audit_call(cfg, tool=name, summary=data, risk_tier=decision.risk_tier, allowed=False)
            return text_result(decision.reason, is_error=True)

        session = manager.get(session_id)
        session.write(data + ("\n" if arguments.get("append_newline", True) and not data.endswith("\n") else ""))
        output = session.read_available(wait_ms=int(arguments.get("wait_ms", 1000)))
        audit_call(cfg, tool=name, summary=f"[{session_id}] {data}", risk_tier=decision.risk_tier, allowed=True)
        return text_result(f"session_id: {session.session_id}\nalive: {session.is_alive()}\nexit_code: {session.exit_code()}\noutput:\n{output.rstrip()}")

    if name == "server_session_read":
        session_id = arguments.get("session_id")
        if not isinstance(session_id, str):
            return text_result("'session_id' is required", is_error=True)
        session = manager.get(session_id)
        output = session.read_available(wait_ms=int(arguments.get("wait_ms", 500)))
        return text_result(f"session_id: {session.session_id}\nalive: {session.is_alive()}\nexit_code: {session.exit_code()}\noutput:\n{output.rstrip()}")

    if name == "server_session_list":
        return text_result(json.dumps(manager.list_sessions(), indent=2))

    if name == "server_session_close":
        session_id = arguments.get("session_id")
        if not isinstance(session_id, str):
            return text_result("'session_id' is required", is_error=True)
        code = manager.close(session_id)
        audit_call(cfg, tool=name, summary=f"close {session_id}", risk_tier="low", allowed=True)
        return text_result(f"Closed session {session_id} (exit_code: {code})")

    return text_result(f"Unknown session tool: {name}", is_error=True)
