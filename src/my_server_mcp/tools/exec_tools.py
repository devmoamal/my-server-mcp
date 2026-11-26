"""One-shot SSH command and sudo execution tools."""

from __future__ import annotations

import shlex
from typing import Any

from ..audit import write_audit_entry
from ..config import ServerConfig
from ..policy import evaluate_command
from ..ssh_client import CommandResult, run_ssh


def make_tool(
    name: str,
    description: str,
    properties: dict[str, Any] | None = None,
    required: list[str] | None = None,
) -> dict[str, Any]:
    """Build an MCP tool definition dict concisely."""
    schema: dict[str, Any] = {"type": "object", "properties": properties or {}}
    if required:
        schema["required"] = required
    return {"name": name, "description": description, "inputSchema": schema}


_EXEC_PROPS = {
    "command": {"type": "string", "description": "Shell command to run."},
    "cwd": {"type": "string", "description": "Optional remote working directory."},
    "timeout": {"type": "integer", "description": "Optional timeout in seconds."},
    "confirm": {"type": "boolean", "description": "Confirm high-risk command in safe mode.", "default": False},
}

EXEC_TOOLS = [
    make_tool("server_exec", "Run a shell command on the server over SSH.", _EXEC_PROPS, ["command"]),
    make_tool("server_sudo_exec", "Run a privileged shell command using sudo -S.", _EXEC_PROPS, ["command"]),
]


def text_result(text: str, is_error: bool = False) -> dict[str, Any]:
    """Return a standard MCP text content payload."""
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def audit_call(
    cfg: ServerConfig,
    *,
    tool: str,
    summary: str,
    risk_tier: str,
    allowed: bool,
    res: CommandResult | None = None,
) -> None:
    """Record an MCP tool call to the configured audit log."""
    write_audit_entry(
        cfg.audit_log,
        tool=tool,
        target=f"{cfg.user}@{cfg.host}:{cfg.port}",
        summary=summary,
        risk_tier=risk_tier,
        allowed=allowed,
        exit_code=res.exit_code if res else None,
        duration_ms=res.duration_ms if res else 0,
    )


def handle_exec(arguments: dict[str, Any], cfg: ServerConfig, *, use_sudo: bool) -> dict[str, Any]:
    """Execute a shell command (optionally via sudo -S) with policy and audit enforcement."""
    command = arguments.get("command")
    if not isinstance(command, str) or not command.strip():
        return text_result("Missing required argument: 'command'", is_error=True)

    tool_name = "server_sudo_exec" if use_sudo else "server_exec"
    if use_sudo and not cfg.allow_sudo:
        audit_call(cfg, tool=tool_name, summary=command, risk_tier="high", allowed=False)
        return text_result("Blocked: SERVER_ALLOW_SUDO=false", is_error=True)

    decision = evaluate_command(command, cfg.policy_mode, cfg.max_command_chars, confirm=bool(arguments.get("confirm", False)))
    if not decision.allowed:
        audit_call(cfg, tool=tool_name, summary=command, risk_tier=decision.risk_tier, allowed=False)
        return text_result(decision.reason, is_error=True)

    cwd = arguments.get("cwd")
    full_cmd = f"cd {shlex.quote(str(cwd).strip())} && {command}" if cwd and str(cwd).strip() else command
    remote_cmd = f"sudo -S -p '' sh -c {shlex.quote(full_cmd)}" if use_sudo else full_cmd
    stdin_data = f"{cfg.sudo_password}\n" if (use_sudo and cfg.sudo_password) else None

    timeout = arguments.get("timeout")
    res = run_ssh(cfg, remote_cmd, timeout=int(timeout) if timeout is not None else None, stdin_data=stdin_data)
    audit_call(cfg, tool=tool_name, summary=command, risk_tier=decision.risk_tier, allowed=True, res=res)
    return text_result(res.format_text(), is_error=not res.ok)
