"""Persistent interactive PTY SSH session manager."""

from __future__ import annotations

import atexit
import os
import pty
import select
import shlex
import signal
import stat
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import ServerConfig
from .ssh_client import _common_ssh_options


def _make_askpass_file(password: str | None) -> str | None:
    if not password:
        return None
    fd, script_path = tempfile.mkstemp(prefix="my-server-sess-ap-", suffix=".sh")
    escaped = password.replace("'", "'\"'\"'")
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(f"#!/bin/sh\nprintf '%s\\n' '{escaped}'\n")
    os.chmod(script_path, stat.S_IRWXU)
    return script_path


@dataclass
class SshSession:
    """Represents a single persistent SSH PTY session."""

    session_id: str
    proc: subprocess.Popen[bytes]
    master_fd: int
    command: str
    created_at: str
    askpass_path: str | None = None
    closed: bool = False
    _buffer: bytearray = field(default_factory=bytearray)

    def is_alive(self) -> bool:
        return not self.closed and self.proc.poll() is None

    def exit_code(self) -> int | None:
        return self.proc.poll()

    def read_available(self, wait_ms: int = 500, idle_ms: int = 150) -> str:
        """Read buffered and newly arriving PTY output up to wait_ms."""
        if self.closed:
            return ""

        deadline = time.monotonic() + (max(0, wait_ms) / 1000.0)
        idle_sec = max(0.02, idle_ms / 1000.0)
        got_data = False

        while True:
            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0:
                break
            timeout = min(remaining, idle_sec) if got_data else remaining

            try:
                readable, _, _ = select.select([self.master_fd], [], [], timeout)
            except (OSError, ValueError):
                break

            if not readable:
                if got_data or self.proc.poll() is not None:
                    break
                continue

            try:
                chunk = os.read(self.master_fd, 8192)
            except OSError:
                break

            if not chunk:
                break
            self._buffer.extend(chunk)
            got_data = True
            if len(self._buffer) >= 131072:
                break

        text = bytes(self._buffer).decode("utf-8", errors="replace")
        self._buffer.clear()
        return text.replace("\r\n", "\n")

    def write(self, data: str) -> None:
        """Write raw bytes to the session PTY."""
        if self.closed:
            raise RuntimeError(f"Session {self.session_id} is closed")
        if self.proc.poll() is not None:
            raise RuntimeError(f"Session {self.session_id} already exited (code {self.proc.returncode})")
        os.write(self.master_fd, data.encode("utf-8"))

    def close(self) -> int | None:
        """Terminate the remote SSH process and clean up local FDs and askpass file."""
        if self.closed:
            return self.proc.returncode
        self.closed = True

        if self.proc.poll() is None:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
                self.proc.wait(timeout=2)
            except Exception:
                try:
                    os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
                    self.proc.wait(timeout=1)
                except Exception:
                    pass

        try:
            os.close(self.master_fd)
        except OSError:
            pass

        if self.askpass_path:
            Path(self.askpass_path).unlink(missing_ok=True)
            self.askpass_path = None

        return self.proc.returncode


class SessionManager:
    """Manages active persistent SSH PTY sessions."""

    def __init__(self) -> None:
        self._sessions: dict[str, SshSession] = {}
        atexit.register(self.close_all)

    def start(
        self,
        cfg: ServerConfig,
        *,
        command: str | None = None,
        cwd: str | None = None,
        wait_ms: int = 800,
    ) -> tuple[SshSession, str]:
        """Start a new persistent SSH session and return (session, initial_output)."""
        remote_cmd = command.strip() if command and command.strip() else "exec ${SHELL:-/bin/bash} -i"
        if cwd and cwd.strip():
            remote_cmd = f"cd {shlex.quote(cwd.strip())} && {remote_cmd}"

        askpass_path = _make_askpass_file(cfg.password)
        env = os.environ.copy()
        env["TERM"] = "dumb"
        if askpass_path:
            env["SSH_ASKPASS"] = askpass_path
            env["SSH_ASKPASS_REQUIRE"] = "force"
            env.setdefault("DISPLAY", "none")

        ssh_cmd = [
            "ssh",
            "-tt",
            *_common_ssh_options(cfg, port_flag="-p"),
            f"{cfg.user}@{cfg.host}",
            remote_cmd,
        ]

        master_fd, slave_fd = pty.openpty()
        try:
            proc = subprocess.Popen(
                ssh_cmd,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                env=env,
                close_fds=True,
                start_new_session=True,
            )
        except Exception:
            os.close(master_fd)
            os.close(slave_fd)
            if askpass_path:
                Path(askpass_path).unlink(missing_ok=True)
            raise
        finally:
            try:
                os.close(slave_fd)
            except OSError:
                pass

        session_id = uuid.uuid4().hex[:8]
        session = SshSession(
            session_id=session_id,
            proc=proc,
            master_fd=master_fd,
            command=remote_cmd,
            created_at=datetime.now(timezone.utc).isoformat(),
            askpass_path=askpass_path,
        )
        self._sessions[session_id] = session
        initial_output = session.read_available(wait_ms=wait_ms)
        return session, initial_output

    def get(self, session_id: str) -> SshSession:
        session = self._sessions.get(session_id)
        if not session:
            raise KeyError(f"Unknown session_id: {session_id}")
        return session

    def list_sessions(self) -> list[dict[str, Any]]:
        return [
            {
                "session_id": s.session_id,
                "alive": s.is_alive(),
                "exit_code": s.exit_code(),
                "command": s.command,
                "created_at": s.created_at,
            }
            for s in self._sessions.values()
        ]

    def close(self, session_id: str) -> int | None:
        session = self.get(session_id)
        code = session.close()
        self._sessions.pop(session_id, None)
        return code

    def close_all(self) -> None:
        for sid in list(self._sessions):
            try:
                self._sessions[sid].close()
            except Exception:
                pass
            self._sessions.pop(sid, None)
