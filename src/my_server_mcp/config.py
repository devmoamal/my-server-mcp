"""Environment-based configuration loader for my-server-mcp."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _load_dotenv(dotenv_path: Path) -> None:
    """Populate os.environ from a .env file without overriding existing variables."""
    if not dotenv_path.is_file():
        return
    for raw_line in dotenv_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip("'\"")
        if key and key not in os.environ:
            os.environ[key] = value


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None or not value.strip():
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class ServerConfig:
    """SSH connection, policy, and audit configuration."""

    host: str
    port: int
    user: str
    password: str | None
    ssh_key: str | None
    allow_sudo: bool
    sudo_password: str | None
    policy_mode: str
    max_command_chars: int
    audit_log: str | None
    timeout: int
    connect_timeout: int
    control_persist: int
    strict_host_key: str

    @classmethod
    def from_env(cls, dotenv_path: Path | None = None) -> "ServerConfig":
        """Build configuration from environment variables (and optional .env file)."""
        target_env = dotenv_path or (Path(__file__).resolve().parents[2] / ".env")
        _load_dotenv(target_env)

        host = os.environ.get("SERVER_HOST", "").strip()
        user = os.environ.get("SERVER_USER", "").strip()
        if not host:
            raise ValueError("SERVER_HOST is required")
        if not user:
            raise ValueError("SERVER_USER is required")

        raw_key = os.environ.get("SERVER_SSH_KEY", "").strip()
        ssh_key = str(Path(raw_key).expanduser()) if raw_key else None
        password = os.environ.get("SERVER_PASSWORD") or None
        sudo_password = os.environ.get("SERVER_SUDO_PASSWORD") or password

        policy_mode = os.environ.get("SERVER_POLICY_MODE", "safe").strip().lower()
        if policy_mode not in {"permissive", "safe", "readonly"}:
            raise ValueError("SERVER_POLICY_MODE must be one of: permissive, safe, readonly")

        raw_audit = os.environ.get("SERVER_AUDIT_LOG", "").strip()
        audit_log = str(Path(raw_audit).expanduser()) if raw_audit else None

        return cls(
            host=host,
            port=int(os.environ.get("SERVER_PORT", "22")),
            user=user,
            password=password,
            ssh_key=ssh_key,
            allow_sudo=_parse_bool(os.environ.get("SERVER_ALLOW_SUDO"), True),
            sudo_password=sudo_password,
            policy_mode=policy_mode,
            max_command_chars=max(100, int(os.environ.get("SERVER_MAX_COMMAND_CHARS", "8000"))),
            audit_log=audit_log,
            timeout=max(1, int(os.environ.get("SERVER_TIMEOUT", "30"))),
            connect_timeout=max(1, int(os.environ.get("SERVER_CONNECT_TIMEOUT", "10"))),
            control_persist=max(0, int(os.environ.get("SERVER_CONTROL_PERSIST", "60"))),
            strict_host_key=os.environ.get("SERVER_STRICT_HOST_KEY", "accept-new").strip(),
        )
