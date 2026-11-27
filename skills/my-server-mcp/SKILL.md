---
name: my-server-mcp
description: Use my-server-mcp tools for remote SSH commands, persistent PTY sessions, file I/O, services, logs, and SCP transfers.
---

# my-server-mcp

Prefer MCP tools over raw `ssh`/`scp`:
- **One-shot / root:** `server_exec`, `server_sudo_exec`
- **Stateful / long-running:** `server_session_start` -> `server_session_write` / `server_session_read` -> `server_session_close`
- **Inspect / files / ops:** `server_info`, `server_list_dir`, `server_read_file`, `server_write_file`, `server_service`, `server_logs`, `server_upload`, `server_download`

Under `SERVER_POLICY_MODE=safe`, pass `confirm=true` only after explicit user approval for destructive commands.
