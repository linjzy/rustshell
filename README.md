# RustShell

[中文文档](README_zh.md)

Cross-platform headless RustDesk client for interactive remote shells, bounded command execution, file transfer, TCP port-forward tunneling, and a single-process Model Context Protocol (MCP) server.

Works on **Windows**, **macOS**, and **Linux** without GUI dependencies.

## Quick Start

```bash
# Build
cargo build --release

# Interactive remote shell (server & key auto-read from local RustDesk2.toml if omitted)
./target/release/rustshell -i <DEVICE_ID> -w <DEVICE_PASSWORD>

# Explicit server and key
./target/release/rustshell \
  --id <DEVICE_ID> \
  --server <RENDEZVOUS_SERVER> \
  --key <PUBLIC_KEY> \
  --password <DEVICE_PASSWORD>
```

## Usage

```text
rustshell [OPTIONS] [COMMAND]

Commands:
  exec <COMMAND>                                Run one bounded command and print structured JSON
  push <LOCAL> <REMOTE>                         Upload one regular file to an exact remote path
  pull <REMOTE> <LOCAL>                         Download one regular file to an exact local path
  ls [--hidden] [--json] <REMOTE>               Inspect a remote directory or file via FileAction
  devices [--json] [--rustdesk-dir <DIR>]       List saved local RustDesk peers without connecting
  tunnel <LOCAL_PORT> <REMOTE_HOST> <REMOTE_PORT>  Forward a local TCP port to a remote target
  mcp [--wrapper <PATH>] [--rustdesk-dir <DIR>] Serve single-process RustDesk MCP tools over stdio

Options:
  -i, --id <ID>              Remote RustDesk device ID
  -s, --server <SERVER>      Rendezvous server host[:port] (falls back to RustDesk2.toml)
  -p, --port <PORT>          Rendezvous server port [default: 21116]
  -k, --key <KEY>            Server public key (falls back to RustDesk2.toml or built-in key)
  -w, --password <PASSWORD>  Device password (prompts interactively if omitted)
      --os-user <OS_USER>    Windows OS username for pre-login / locked-screen terminal
      --os-pass <OS_PASS>    Windows OS password for pre-login / locked-screen terminal
  -q, --quit-key <CHAR>      Ctrl+<key> letter to close interactive terminal [default: q]
  -d, --debug                Enable debug logging
  -h, --help                 Print help
```

## Environment Variables

CLI flags take precedence over environment variables; server and public key also fall back to the local `RustDesk2.toml`.

| Variable | CLI flag | Description |
|---|---|---|
| `RUSTSHELL_ID` | `--id` | Remote device ID |
| `RUSTSHELL_SERVER` | `--server` | Rendezvous server host or `host:port` |
| `RUSTSHELL_PORT` | `--port` | Rendezvous server port |
| `RUSTSHELL_KEY` | `--key` | Rendezvous/relay public key |
| `RUSTSHELL_PASSWORD` | `--password` | Device permanent password |
| `RUSTSHELL_PASSWORD_FILE` | `--password-file` | Path to a file containing the device password |
| `RUSTSHELL_OS_USER` | `--os-user` | Windows OS login username (for pre-login SYSTEM service) |
| `RUSTSHELL_OS_PASS` | `--os-pass` | Windows OS login password |
| `RUSTSHELL_QUIT_KEY` | `--quit-key` | Interactive quit key letter (`a-z`) |
| `RUSTSHELL_DEBUG` | `--debug` | Set `1` or `true` for debug logs |
| `RUSTDESK_CONFIG_DIR` | `--rustdesk-dir` | Override local RustDesk config directory |

## MCP Server (`v0.6.0` Single-Process Actor Pool)

`rustshell mcp` runs all sessions, file transfers, and TCP tunnels **in-process** with zero child-session subprocesses:

```bash
# Option A: Native config + password file / environment
RUSTSHELL_PASSWORD_FILE=~/.config/rustshell/pass rustshell mcp

# Option B: Existing controller wrapper (`mcp-config` handshake or legacy env fallback)
rustshell mcp --wrapper /absolute/path/to/rustshell.sh
```

When `--wrapper` is used, `rustshell mcp` performs a one-shot `wrapper mcp-config` JSON handshake (`{"server","port","key","password","os_user","os_pass","rustdesk_dir"}`) and reads `RustDesk2.toml` and `peers/*.toml` natively in Rust. Credentials never appear in MCP tool arguments or outputs.

### Provided MCP Tools

| Tool | Channel | Read-Only | Description |
|---|---|---|---|
| `rustdesk_list_devices` | local TOML | Yes | Live saved-device discovery (`id`, `hostname`, `alias`, `platform`, `username`) without opening network connections |
| `rustdesk_list_path` | `file` | Yes | Inspect remote directory entries, Windows drives (`/`), or single-file metadata (`exists`, `size`, `modified_unix_sec`) without opening a terminal |
| `rustdesk_run_command` | `terminal` | No | Execute a bounded command/script (up to 64 KiB) via a resident no-echo worker; isolates timeouts/cancellations per `terminal_id` and never replays |
| `rustdesk_upload_file` | `file` (+`terminal` fallback) | No | Upload regular files with optional `overwrite: false`, live `notifications/progress`, up to 32 verified resume reconnects, and automatic `>4 GiB` verified tail chunk completion |
| `rustdesk_download_file` | `file` (+`terminal` fallback) | No | Download regular files with optional `overwrite: false`, live `notifications/progress`, verified local SHA-256, and automatic `>4 GiB` verified tail chunk completion |
| `rustdesk_open_tunnel` | `port_forward` | No | Bind a local TCP port (`0` for ephemeral) forwarded to `remote_host:remote_port` with immediate preflight authentication |
| `rustdesk_list_tunnels` | in-memory | Yes | Inspect active tunnels, connection counts, and `tx_bytes` / `rx_bytes` |
| `rustdesk_close_tunnel` | in-memory | No | Close one tunnel by `tunnel_id` or close matching tunnels with `all: true` |

## Container Image

Multi-arch (`linux/amd64` and `linux/arm64`) images are published to `ghcr.io/linjzy/rustshell`:

```bash
docker run --rm -it \
  -v "$PWD:/data" -w /data \
  -e RUSTSHELL_ID -e RUSTSHELL_SERVER -e RUSTSHELL_KEY -e RUSTSHELL_PASSWORD \
  ghcr.io/linjzy/rustshell:latest \
  push /data/report.txt /Users/name/Desktop/report.txt
```

## License

AGPL-3.0
