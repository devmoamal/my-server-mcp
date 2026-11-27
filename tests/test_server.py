"""Unit tests for my-server-mcp config, policy guardrails, audit logging, SSH, and MCP tools."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from my_server_mcp.config import ServerConfig
from my_server_mcp.policy import evaluate_command
from my_server_mcp.server import apply_cli_overrides, handle_message
from my_server_mcp.sessions import SessionManager
from my_server_mcp.ssh_client import CommandResult, _common_ssh_options


def _make_cfg(**overrides: object) -> ServerConfig:
    defaults: dict[str, object] = {
        "host": "192.168.1.10",
        "port": 22,
        "user": "root",
        "password": None,
        "ssh_key": None,
        "allow_sudo": True,
        "sudo_password": None,
        "policy_mode": "safe",
        "max_command_chars": 8000,
        "audit_log": None,
        "timeout": 30,
        "connect_timeout": 10,
        "control_persist": 60,
        "strict_host_key": "accept-new",
    }
    defaults.update(overrides)
    return ServerConfig(**defaults)  # type: ignore[arg-type]


class ConfigTests(unittest.TestCase):
    def test_from_env_and_dotenv(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dotenv = Path(tmp) / ".env"
            dotenv.write_text(
                "SERVER_HOST=10.0.0.5\n"
                "SERVER_USER=admin\n"
                "SERVER_PORT=2222\n"
                "SERVER_PASSWORD='secret'\n"
                "SERVER_POLICY_MODE=readonly\n"
                "SERVER_ALLOW_SUDO=false\n",
                encoding="utf-8",
            )
            cleaned = {k: v for k, v in os.environ.items() if not k.startswith("SERVER_")}
            with patch.dict(os.environ, cleaned, clear=True):
                cfg = ServerConfig.from_env(dotenv_path=dotenv)

        self.assertEqual(cfg.host, "10.0.0.5")
        self.assertEqual(cfg.user, "admin")
        self.assertEqual(cfg.port, 2222)
        self.assertEqual(cfg.password, "secret")
        self.assertEqual(cfg.sudo_password, "secret")
        self.assertEqual(cfg.policy_mode, "readonly")
        self.assertFalse(cfg.allow_sudo)

    def test_invalid_policy_mode_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty_env = Path(tmp) / ".env"
            with patch.dict(
                os.environ,
                {"SERVER_HOST": "10.0.0.1", "SERVER_USER": "root", "SERVER_POLICY_MODE": "bogus"},
                clear=True,
            ):
                with self.assertRaises(ValueError):
                    ServerConfig.from_env(dotenv_path=empty_env)


class PolicyTests(unittest.TestCase):
    def test_safe_blocks_high_risk_without_confirm(self) -> None:
        d1 = evaluate_command("rm -rf /", "safe", 8000, confirm=False)
        self.assertFalse(d1.allowed)
        self.assertEqual(d1.risk_tier, "high")

        d2 = evaluate_command("rm -rf /", "safe", 8000, confirm=True)
        self.assertTrue(d2.allowed)

    def test_readonly_allows_inspection_and_blocks_writes(self) -> None:
        self.assertTrue(evaluate_command("df -h /", "readonly", 8000).allowed)
        self.assertFalse(evaluate_command("systemctl restart nginx", "readonly", 8000).allowed)
        self.assertFalse(evaluate_command("ls > out.txt", "readonly", 8000).allowed)

    def test_max_command_chars(self) -> None:
        decision = evaluate_command("echo " + ("a" * 200), "permissive", 100)
        self.assertFalse(decision.allowed)


class SshClientTests(unittest.TestCase):
    def test_key_mode_uses_batch_and_control_master(self) -> None:
        cfg = _make_cfg(ssh_key="/tmp/id_ed25519", control_persist=60)
        opts = _common_ssh_options(cfg, port_flag="-p")
        self.assertIn("BatchMode=yes", opts)
        self.assertIn("ControlMaster=auto", opts)
        self.assertIn("/tmp/id_ed25519", opts)

    def test_password_mode_skips_batch_mode(self) -> None:
        cfg = _make_cfg(password="pw", control_persist=0)
        opts = _common_ssh_options(cfg, port_flag="-p")
        self.assertNotIn("BatchMode=yes", opts)
        self.assertNotIn("ControlMaster=auto", opts)


class McpProtocolAndToolsTests(unittest.TestCase):
    def test_tools_list_exposes_all_pro_tools(self) -> None:
        list_resp = handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert list_resp is not None
        names = [t["name"] for t in list_resp["result"]["tools"]]
        self.assertEqual(
            names,
            [
                "server_exec",
                "server_sudo_exec",
                "server_session_start",
                "server_session_write",
                "server_session_read",
                "server_session_list",
                "server_session_close",
                "server_info",
                "server_list_dir",
                "server_read_file",
                "server_write_file",
                "server_service",
                "server_logs",
                "server_upload",
                "server_download",
            ],
        )

    def test_persistent_pty_session_lifecycle(self) -> None:
        cfg = _make_cfg()
        mgr = SessionManager()
        real_popen = subprocess.Popen

        def fake_popen(cmd, **kwargs):  # type: ignore[no-untyped-def]
            return real_popen(["/bin/sh"], **{k: v for k, v in kwargs.items() if k != "env"})

        with patch("my_server_mcp.sessions.subprocess.Popen", side_effect=fake_popen):
            start_resp = handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {"name": "server_session_start", "arguments": {"wait_ms": 200}},
                },
                cfg=cfg,
                session_manager=mgr,
            )
            assert start_resp is not None
            self.assertFalse(start_resp["result"]["isError"])
            sid = start_resp["result"]["content"][0]["text"].splitlines()[0].split(": ")[1]

            w1 = handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "server_session_write",
                        "arguments": {"session_id": sid, "input": "cd /tmp && pwd", "wait_ms": 400},
                    },
                },
                cfg=cfg,
                session_manager=mgr,
            )
            assert w1 is not None
            self.assertIn("tmp", w1["result"]["content"][0]["text"])

            blocked = handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "tools/call",
                    "params": {
                        "name": "server_session_write",
                        "arguments": {"session_id": sid, "input": "rm -rf /"},
                    },
                },
                cfg=cfg,
                session_manager=mgr,
            )
            assert blocked is not None
            self.assertTrue(blocked["result"]["isError"])

            listed = handle_message(
                {"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "server_session_list"}},
                cfg=cfg,
                session_manager=mgr,
            )
            assert listed is not None
            self.assertIn(sid, listed["result"]["content"][0]["text"])

            closed = handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 14,
                    "method": "tools/call",
                    "params": {"name": "server_session_close", "arguments": {"session_id": sid}},
                },
                cfg=cfg,
                session_manager=mgr,
            )
            assert closed is not None
            self.assertFalse(closed["result"]["isError"])

    def test_tools_call_exec(self) -> None:
        cfg = _make_cfg()
        with patch("my_server_mcp.tools.exec_tools.run_ssh", return_value=CommandResult(0, "root\n", "")) as mock_ssh:
            resp = handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "server_exec", "arguments": {"command": "whoami"}},
                },
                cfg=cfg,
            )
        assert resp is not None
        mock_ssh.assert_called_once()
        self.assertFalse(resp["result"]["isError"])
        self.assertIn("root", resp["result"]["content"][0]["text"])

    def test_cli_overrides_map_to_env(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            apply_cli_overrides(["--host", "10.1.2.3", "--port", "2222", "--user", "ops", "--no-sudo", "--policy", "readonly"])
            cfg = ServerConfig.from_env(dotenv_path=Path("/nonexistent/.env"))
        self.assertEqual(cfg.host, "10.1.2.3")
        self.assertEqual(cfg.port, 2222)
        self.assertEqual(cfg.user, "ops")
        self.assertFalse(cfg.allow_sudo)
        self.assertEqual(cfg.policy_mode, "readonly")

    def test_sudo_exec_and_audit_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audit_file = Path(tmp) / "audit.jsonl"
            cfg = _make_cfg(sudo_password="pw", audit_log=str(audit_file))
            with patch(
                "my_server_mcp.tools.exec_tools.run_ssh",
                return_value=CommandResult(0, "active\n", "", duration_ms=12),
            ) as mock_ssh:
                resp = handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "server_sudo_exec",
                            "arguments": {"command": "systemctl status ssh", "cwd": "/etc"},
                        },
                    },
                    cfg=cfg,
                )
            assert resp is not None
            self.assertFalse(resp["result"]["isError"])
            called_cmd = mock_ssh.call_args.args[1]
            self.assertIn("sudo -S -p '' sh -c", called_cmd)
            self.assertEqual(mock_ssh.call_args.kwargs["stdin_data"], "pw\n")

            mode = stat.S_IMODE(audit_file.stat().st_mode)
            self.assertEqual(mode, 0o600)
            entry = json.loads(audit_file.read_text(encoding="utf-8").strip())
            self.assertEqual(entry["tool"], "server_sudo_exec")
            self.assertTrue(entry["allowed"])

    def test_sudo_blocked_when_disabled(self) -> None:
        cfg = _make_cfg(allow_sudo=False)
        resp = handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "server_sudo_exec", "arguments": {"command": "id"}},
            },
            cfg=cfg,
        )
        assert resp is not None
        self.assertTrue(resp["result"]["isError"])
        self.assertIn("SERVER_ALLOW_SUDO=false", resp["result"]["content"][0]["text"])

    def test_write_file_and_service_and_logs(self) -> None:
        cfg = _make_cfg()
        with patch(
            "my_server_mcp.tools.system_tools.run_ssh",
            return_value=CommandResult(0, "ok\n", "", duration_ms=5),
        ) as mock_ssh:
            w_resp = handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "server_write_file",
                        "arguments": {"path": "/tmp/hello.txt", "content": "hi\n"},
                    },
                },
                cfg=cfg,
            )
            s_resp = handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "server_service",
                        "arguments": {"manager": "docker", "action": "list"},
                    },
                },
                cfg=cfg,
            )
            l_resp = handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {
                        "name": "server_logs",
                        "arguments": {"source": "nginx", "is_unit": True, "lines": 25, "grep": "error"},
                    },
                },
                cfg=cfg,
            )
        assert w_resp and s_resp and l_resp
        self.assertFalse(w_resp["result"]["isError"])
        self.assertFalse(s_resp["result"]["isError"])
        self.assertFalse(l_resp["result"]["isError"])
        self.assertEqual(mock_ssh.call_count, 3)


if __name__ == "__main__":
    unittest.main()
