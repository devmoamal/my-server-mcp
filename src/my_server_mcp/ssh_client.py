"""SSH and SCP execution helpers supporting keys, SSH_ASKPASS, ControlMaster, and stdin."""

from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from .config import ServerConfig


@dataclass(frozen=True)
class CommandResult:
    """Structured result from an SSH or SCP subprocess call."""

    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int = 0
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return not self.timed_out and self.exit_code == 0

    def format_text(self) -> str:
        """Format output cleanly for MCP tool text responses."""
        status = "Command timed out" if self.timed_out else f"exit_code: {self.exit_code}"
        lines = [f"{status} ({self.duration_ms}ms)"]
        if self.stdout.strip():
            lines.append(f"stdout:\n{self.stdout.rstrip()}")
        if self.stderr.strip():
            lines.append(f"stderr:\n{self.stderr.rstrip()}")
        return "\n".join(lines)


@contextmanager
def _askpass_env(password: str | None) -> Iterator[dict[str, str]]:
    """Create a temporary 0700 SSH_ASKPASS helper script when password auth is enabled."""
    env = os.environ.copy()
    if not password:
        yield env
        return

    fd, script_path = tempfile.mkstemp(prefix="my-server-askpass-", suffix=".sh")
    try:
        escaped = password.replace("'", "'\"'\"'")
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(f"#!/bin/sh\nprintf '%s\\n' '{escaped}'\n")
        os.chmod(script_path, stat.S_IRWXU)

        env["SSH_ASKPASS"] = script_path
        env["SSH_ASKPASS_REQUIRE"] = "force"
        env.setdefault("DISPLAY", "none")
        yield env
    finally:
        Path(script_path).unlink(missing_ok=True)


def _common_ssh_options(cfg: ServerConfig, port_flag: str) -> list[str]:
    opts = [
        port_flag,
        str(cfg.port),
        "-o",
        f"StrictHostKeyChecking={cfg.strict_host_key}",
        "-o",
        f"ConnectTimeout={cfg.connect_timeout}",
    ]
    if cfg.control_persist > 0:
        sock_path = f"/tmp/msm-{os.getuid()}-%C"
        opts.extend([
            "-o", "ControlMaster=auto",
            "-o", f"ControlPath={sock_path}",
            "-o", f"ControlPersist={cfg.control_persist}",
        ])
    if cfg.ssh_key:
        opts.extend(["-i", cfg.ssh_key, "-o", "IdentitiesOnly=yes"])
    if not cfg.password:
        opts.extend(["-o", "BatchMode=yes"])
    else:
        opts.extend(["-o", "PreferredAuthentications=publickey,password,keyboard-interactive"])
    return opts


def _run(
    cmd: list[str],
    cfg: ServerConfig,
    timeout: int,
    stdin_data: str | None = None,
) -> CommandResult:
    started = time.monotonic()
    with _askpass_env(cfg.password) as env:
        try:
            proc = subprocess.run(
                cmd,
                input=stdin_data,
                capture_output=True,
                text=True,
                timeout=max(1, timeout),
                env=env,
            )
            elapsed_ms = int((time.monotonic() - started) * 1000)
            return CommandResult(
                exit_code=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
                duration_ms=elapsed_ms,
            )
        except subprocess.TimeoutExpired as exc:
            elapsed_ms = int((time.monotonic() - started) * 1000)
            out = exc.stdout if isinstance(exc.stdout, str) else ""
            err = exc.stderr if isinstance(exc.stderr, str) else ""
            return CommandResult(
                exit_code=-1,
                stdout=out,
                stderr=err,
                duration_ms=elapsed_ms,
                timed_out=True,
            )


def run_ssh(
    cfg: ServerConfig,
    command: str,
    timeout: int | None = None,
    stdin_data: str | None = None,
) -> CommandResult:
    """Execute a shell command on the configured remote server."""
    cmd = [
        "ssh",
        *_common_ssh_options(cfg, port_flag="-p"),
        f"{cfg.user}@{cfg.host}",
        command,
    ]
    return _run(cmd, cfg, timeout=timeout or cfg.timeout, stdin_data=stdin_data)


def run_scp(
    cfg: ServerConfig,
    source: str,
    destination: str,
    timeout: int = 120,
) -> CommandResult:
    """Transfer a file or directory using recursive SCP."""
    cmd = [
        "scp",
        "-r",
        *_common_ssh_options(cfg, port_flag="-P"),
        source,
        destination,
    ]
    return _run(cmd, cfg, timeout=timeout)
