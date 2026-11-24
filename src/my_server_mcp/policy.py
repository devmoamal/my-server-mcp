"""Command risk classification and policy enforcement."""

from __future__ import annotations

import re
from dataclasses import dataclass

HIGH_RISK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("recursive root/home delete", re.compile(r"\brm\s+-[^\s]*[rf][^\s]*\s+(/|\*|~)(?:\s|$)")),
    ("filesystem format", re.compile(r"\bmkfs(?:\.[a-z0-9]+)?\b")),
    ("raw block device write", re.compile(r"\bdd\b[^\n]*\bof=/dev/")),
    ("fork bomb", re.compile(r":\(\)\s*\{\s*:\|:&\s*\}\s*;:")),
    ("system power state change", re.compile(r"\b(shutdown|reboot|poweroff|halt|init\s+[06])\b")),
    ("wipe disk partition table", re.compile(r"\b(wipefs|sgdisk\s+-Z|parted\b[^\n]*mklabel)\b")),
)

READONLY_ALLOWED_PREFIXES = (
    "ls",
    "ll",
    "cat",
    "head",
    "tail",
    "grep",
    "rg",
    "find",
    "stat",
    "wc",
    "du",
    "df",
    "free",
    "uptime",
    "uname",
    "hostname",
    "whoami",
    "id",
    "ps",
    "top",
    "htop",
    "ss",
    "netstat",
    "ip",
    "env",
    "printenv",
    "pwd",
    "which",
    "journalctl",
    "systemctl status",
    "systemctl is-active",
    "docker ps",
    "docker logs",
    "docker inspect",
    "docker stats",
)

SHELL_WRITE_OPERATORS = re.compile(r"(?:>>?|<<|\|\s*tee\b|;|\&\&|\|\|)")


@dataclass(frozen=True)
class PolicyDecision:
    """Result of evaluating a command against the configured policy."""

    allowed: bool
    risk_tier: str
    reason: str = ""


def classify_command(command: str) -> tuple[str, str]:
    """Return (risk_tier, reason) for a shell command: low | medium | high."""
    stripped = command.strip()
    for label, pattern in HIGH_RISK_PATTERNS:
        if pattern.search(stripped):
            return ("high", f"Matched high-risk operation: {label}")

    lowered = stripped.lower()
    if not SHELL_WRITE_OPERATORS.search(stripped) and any(
        lowered == prefix or lowered.startswith(prefix + " ") for prefix in READONLY_ALLOWED_PREFIXES
    ):
        return ("low", "")

    return ("medium", "Modifies state or uses compound shell operators")


def evaluate_command(
    command: str,
    policy_mode: str,
    max_chars: int,
    confirm: bool = False,
) -> PolicyDecision:
    """Check whether a command may execute under the active policy mode."""
    if len(command) > max_chars:
        return PolicyDecision(
            allowed=False,
            risk_tier="high",
            reason=f"Command length ({len(command)}) exceeds SERVER_MAX_COMMAND_CHARS ({max_chars})",
        )

    risk_tier, reason = classify_command(command)

    if policy_mode == "readonly" and risk_tier != "low":
        return PolicyDecision(
            allowed=False,
            risk_tier=risk_tier,
            reason=f"Blocked by SERVER_POLICY_MODE=readonly ({reason})",
        )

    if policy_mode == "safe" and risk_tier == "high" and not confirm:
        return PolicyDecision(
            allowed=False,
            risk_tier="high",
            reason=f"Blocked by SERVER_POLICY_MODE=safe ({reason}). Re-run with confirm=true after user confirmation.",
        )

    return PolicyDecision(allowed=True, risk_tier=risk_tier, reason=reason)
