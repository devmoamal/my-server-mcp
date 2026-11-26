"""System inspection, file I/O, service, log, and SCP transfer tools."""

from __future__ import annotations

import shlex
from typing import Any

from ..config import ServerConfig
from ..ssh_client import run_scp, run_ssh
from .exec_tools import audit_call, make_tool, text_result

SYSTEM_TOOLS = [
    make_tool("server_info", "Collect hostname, OS, uptime, RAM, disk usage, and listening ports."),
    make_tool("server_list_dir", "List files and permissions in a remote directory.", {"path": {"type": "string", "default": "."}, "all": {"type": "boolean", "default": True}}),
    make_tool("server_read_file", "Read a remote text file (optionally by line range).", {"path": {"type": "string"}, "start_line": {"type": "integer"}, "end_line": {"type": "integer"}}, ["path"]),
    make_tool("server_write_file", "Write or append text to a remote file via stdin.", {"path": {"type": "string"}, "content": {"type": "string"}, "append": {"type": "boolean", "default": False}}, ["path", "content"]),
    make_tool(
        "server_service",
        "Inspect or manage systemd services or Docker containers.",
        {
            "manager": {"type": "string", "enum": ["systemd", "docker"]},
            "action": {"type": "string", "enum": ["list", "status", "logs", "start", "stop", "restart"]},
            "name": {"type": "string"},
            "lines": {"type": "integer", "default": 50},
        },
        ["manager", "action"],
    ),
    make_tool(
        "server_logs",
        "Tail and optionally filter a remote log file or systemd journal unit.",
        {"source": {"type": "string"}, "is_unit": {"type": "boolean", "default": False}, "lines": {"type": "integer", "default": 100}, "grep": {"type": "string"}},
        ["source"],
    ),
    make_tool("server_upload", "Upload a local file or directory to the server via SCP.", {"local_path": {"type": "string"}, "remote_path": {"type": "string"}}, ["local_path", "remote_path"]),
    make_tool("server_download", "Download a file or directory from the server via SCP.", {"remote_path": {"type": "string"}, "local_path": {"type": "string"}}, ["remote_path", "local_path"]),
]


def _handle_service(arguments: dict[str, Any], cfg: ServerConfig) -> dict[str, Any]:
    manager, action = arguments.get("manager"), arguments.get("action")
    name = arguments.get("name", "")
    lines = max(1, min(1000, int(arguments.get("lines", 50))))

    if action != "list" and (not isinstance(name, str) or not name.strip()):
        return text_result("'name' is required unless action is 'list'", is_error=True)

    mutating = action in {"start", "stop", "restart"}
    if cfg.policy_mode == "readonly" and mutating:
        return text_result(f"Blocked by SERVER_POLICY_MODE=readonly: {manager} {action}", is_error=True)

    qname = shlex.quote(name.strip()) if name else ""
    commands = {
        "systemd": {
            "list": "systemctl list-units --type=service --state=running --no-pager",
            "status": f"systemctl status {qname} --no-pager",
            "logs": f"journalctl -u {qname} -n {lines} --no-pager",
            "start": f"systemctl start {qname}",
            "stop": f"systemctl stop {qname}",
            "restart": f"systemctl restart {qname}",
        },
        "docker": {
            "list": "docker ps -a --format 'table {{.Names}}\\t{{.Status}}\\t{{.Image}}\\t{{.Ports}}'",
            "status": f"docker inspect --format '{{{{.State.Status}}}} (restarts={{{{.RestartCount}}}})' {qname}",
            "logs": f"docker logs --tail {lines} {qname}",
            "start": f"docker start {qname}",
            "stop": f"docker stop {qname}",
            "restart": f"docker restart {qname}",
        },
    }
    cmd = commands.get(str(manager), {}).get(str(action))
    if not cmd:
        return text_result(f"Invalid manager/action: {manager}/{action}", is_error=True)

    res = run_ssh(cfg, cmd, timeout=20)
    audit_call(cfg, tool="server_service", summary=f"{manager} {action} {name}".strip(), risk_tier="medium" if mutating else "low", allowed=True, res=res)
    return text_result(res.format_text(), is_error=not res.ok)


def handle_system_tool(name: str, arguments: dict[str, Any], cfg: ServerConfig) -> dict[str, Any]:
    """Dispatch system inspection, file, service, log, and SCP transfer tools."""
    if name == "server_info":
        res = run_ssh(cfg, "hostname && uname -a && uptime && free -h && df -h / && ss -tulpn 2>/dev/null | head -n 20", timeout=15)
        audit_call(cfg, tool=name, summary="server_info", risk_tier="low", allowed=True, res=res)
        return text_result(res.format_text(), is_error=not res.ok)

    if name == "server_list_dir":
        flags = "-la" if arguments.get("all", True) else "-l"
        res = run_ssh(cfg, f"ls {flags} {shlex.quote(str(arguments.get('path') or '.'))}", timeout=15)
        return text_result(res.format_text(), is_error=not res.ok)

    if name == "server_read_file":
        path = arguments.get("path")
        if not isinstance(path, str) or not path.strip():
            return text_result("'path' is required", is_error=True)
        qpath = shlex.quote(path.strip())
        start, end = arguments.get("start_line"), arguments.get("end_line")
        if start is not None or end is not None:
            s = max(1, int(start or 1))
            e = max(s, int(end or (s + 399)))
            cmd = f"sed -n '{s},{e}p' {qpath}"
        else:
            cmd = f"head -c 65536 {qpath}"
        res = run_ssh(cfg, cmd, timeout=15)
        return text_result(res.format_text(), is_error=not res.ok)

    if name == "server_write_file":
        if cfg.policy_mode == "readonly":
            return text_result("Blocked by SERVER_POLICY_MODE=readonly", is_error=True)
        path, content = arguments.get("path"), arguments.get("content")
        if not isinstance(path, str) or not path.strip() or not isinstance(content, str):
            return text_result("'path' and 'content' are required", is_error=True)
        op = ">>" if arguments.get("append", False) else ">"
        res = run_ssh(cfg, f"cat {op} {shlex.quote(path.strip())}", timeout=20, stdin_data=content)
        audit_call(cfg, tool=name, summary=f"write {path}", risk_tier="medium", allowed=True, res=res)
        return text_result(res.format_text(), is_error=not res.ok)

    if name == "server_service":
        return _handle_service(arguments, cfg)

    if name == "server_logs":
        source = arguments.get("source")
        if not isinstance(source, str) or not source.strip():
            return text_result("'source' is required", is_error=True)
        lines = max(1, min(2000, int(arguments.get("lines", 100))))
        qsrc = shlex.quote(source.strip())
        base = f"journalctl -u {qsrc} -n {lines} --no-pager" if arguments.get("is_unit") else f"tail -n {lines} {qsrc}"
        grep_pat = arguments.get("grep")
        cmd = f"{base} | grep -iF -- {shlex.quote(str(grep_pat))}" if grep_pat else base
        res = run_ssh(cfg, cmd, timeout=20)
        return text_result(res.format_text(), is_error=not res.ok)

    if name == "server_upload":
        if cfg.policy_mode == "readonly":
            return text_result("Blocked by SERVER_POLICY_MODE=readonly", is_error=True)
        local_path, remote_path = arguments.get("local_path"), arguments.get("remote_path")
        if not local_path or not remote_path:
            return text_result("'local_path' and 'remote_path' are required", is_error=True)
        res = run_scp(cfg, str(local_path), f"{cfg.user}@{cfg.host}:{remote_path}")
        audit_call(cfg, tool=name, summary=f"{local_path} -> {remote_path}", risk_tier="medium", allowed=True, res=res)
        return text_result(res.format_text(), is_error=not res.ok)

    if name == "server_download":
        remote_path, local_path = arguments.get("remote_path"), arguments.get("local_path")
        if not remote_path or not local_path:
            return text_result("'remote_path' and 'local_path' are required", is_error=True)
        res = run_scp(cfg, f"{cfg.user}@{cfg.host}:{remote_path}", str(local_path))
        audit_call(cfg, tool=name, summary=f"{remote_path} -> {local_path}", risk_tier="low", allowed=True, res=res)
        return text_result(res.format_text(), is_error=not res.ok)

    return text_result(f"Unknown tool: {name}", is_error=True)
