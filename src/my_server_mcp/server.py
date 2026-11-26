"""Zero-dependency JSON-RPC 2.0 stdio MCP server and CLI entrypoint."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from . import __version__
from .config import ServerConfig
from .sessions import SessionManager
from .tools import TOOLS, dispatch_tool

SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")
SESSION_MANAGER = SessionManager()


def handle_message(
    msg: dict[str, Any],
    cfg: ServerConfig | None = None,
    session_manager: SessionManager | None = None,
) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 request and return a response dict (or None for notifications)."""
    req_id = msg.get("id")
    if req_id is None:
        return None

    method = msg.get("method", "")
    params = msg.get("params") or {}

    if method == "initialize":
        client_ver = params.get("protocolVersion")
        proto = client_ver if client_ver in SUPPORTED_PROTOCOL_VERSIONS else SUPPORTED_PROTOCOL_VERSIONS[-1]
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "my-server-mcp", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        try:
            active_cfg = cfg or ServerConfig.from_env()
            result = dispatch_tool(
                params.get("name", ""),
                params.get("arguments") or {},
                active_cfg,
                session_manager=session_manager or SESSION_MANAGER,
            )
        except Exception as exc:
            result = {"content": [{"type": "text", "text": f"Error: {exc}"}], "isError": True}
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def apply_cli_overrides(argv: list[str] | None = None) -> None:
    """Parse optional CLI flags and map them to SERVER_* environment variables."""
    parser = argparse.ArgumentParser(prog="my-server-mcp", description="Zero-dependency SSH/SCP MCP server.")
    parser.add_argument("--host", help="Target server IP or hostname (SERVER_HOST)")
    parser.add_argument("--port", type=int, help="SSH port (SERVER_PORT)")
    parser.add_argument("--user", help="SSH username (SERVER_USER)")
    parser.add_argument("--password", help="SSH password (SERVER_PASSWORD)")
    parser.add_argument("--key", help="SSH private key path (SERVER_SSH_KEY)")
    parser.add_argument("--policy", choices=["safe", "readonly", "permissive"], help="Policy mode (SERVER_POLICY_MODE)")
    parser.add_argument("--no-sudo", action="store_true", help="Disable server_sudo_exec (SERVER_ALLOW_SUDO=false)")
    parser.add_argument("--audit-log", help="Owner-only JSONL audit log path (SERVER_AUDIT_LOG)")

    args = parser.parse_args(argv)
    mapping = {
        "SERVER_HOST": args.host,
        "SERVER_PORT": str(args.port) if args.port is not None else None,
        "SERVER_USER": args.user,
        "SERVER_PASSWORD": args.password,
        "SERVER_SSH_KEY": args.key,
        "SERVER_POLICY_MODE": args.policy,
        "SERVER_ALLOW_SUDO": "false" if args.no_sudo else None,
        "SERVER_AUDIT_LOG": args.audit_log,
    }
    for key, value in mapping.items():
        if value is not None:
            os.environ[key] = value


def main(argv: list[str] | None = None) -> None:
    """Run the stdio JSON-RPC server loop."""
    apply_cli_overrides(argv)
    try:
        while True:
            line = sys.stdin.readline()
            if not line:
                break
            raw = line.strip()
            if not raw:
                continue
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError as exc:
                resp: dict[str, Any] | None = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
            else:
                resp = handle_message(msg) if isinstance(msg, dict) else None

            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()
    finally:
        SESSION_MANAGER.close_all()


if __name__ == "__main__":
    main()
