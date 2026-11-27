<div align="center">

# my-server-mcp

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/deps-zero-brightgreen.svg)](#)
[![MCP](https://img.shields.io/badge/MCP-compatible-orange.svg)](https://modelcontextprotocol.io)
[![MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](./LICENSE)

Zero-dependency Python 3 SSH/SCP MCP server & plugin with persistent PTY sessions, `sudo`, and safety policies.

</div>

## Tools

| Category | Tools |
| --- | --- |
| **Exec** | `server_exec`, `server_sudo_exec` (`cwd`, `timeout`, `confirm`) |
| **Sessions** | `server_session_start`, `server_session_write`, `server_session_read`, `server_session_list`, `server_session_close` |
| **Files** | `server_list_dir`, `server_read_file`, `server_write_file` |
| **Ops** | `server_info`, `server_service` (`systemd`/`docker`), `server_logs` |
| **Transfer** | `server_upload`, `server_download` (`scp -r`) |

## Install

```bash
# Run directly with uvx (no clone needed)
uvx --from git+https://github.com/devmoamal/my-server-mcp my-server-mcp --help

# Or install with pip
pip install git+https://github.com/devmoamal/my-server-mcp
```

### Antigravity (Plugin + Skill + MCP)

```bash
git clone https://github.com/devmoamal/my-server-mcp ~/.gemini/config/plugins/my-server-mcp
```

Configure credentials in `.env` (see [`.env.example`](./.env.example)).

### Claude (`claude_desktop_config.json` / Claude Code)

```bash
claude mcp add my-server-mcp -e SERVER_HOST=192.168.1.100 -e SERVER_USER=root -e SERVER_PASSWORD=pass -- my-server-mcp
```

```json
{
  "mcpServers": {
    "my-server-mcp": {
      "command": "my-server-mcp",
      "env": { "SERVER_HOST": "192.168.1.100", "SERVER_USER": "root", "SERVER_PASSWORD": "pass" }
    }
  }
}
```

### Codex (`~/.codex/config.toml` / Codex CLI)

```bash
codex mcp add my-server-mcp --env SERVER_HOST=192.168.1.100 --env SERVER_USER=root --env SERVER_PASSWORD=pass -- my-server-mcp
```

```toml
[mcp_servers.my-server-mcp]
command = "my-server-mcp"

[mcp_servers.my-server-mcp.env]
SERVER_HOST = "192.168.1.100"
SERVER_USER = "root"
SERVER_PASSWORD = "pass"
```

## Config

Set via `.env`, client `env`, or CLI flags (`--host`, `--port`, `--user`, `--password`, `--key`, `--policy`, `--no-sudo`, `--audit-log`).

## Test

```bash
python3 -m unittest discover -s tests -v
```
