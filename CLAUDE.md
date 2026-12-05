# CLAUDE.md

This file provides guidance when working with code in this repository.

## Build, Lint & Test

```bash
cargo clippy --all-targets -- -D warnings   # Lint gate
cargo test                                  # Unit + local integration tests
cargo build --release                       # Release binary
./target/release/rustshell --help
./target/release/rustshell mcp --wrapper /absolute/path/to/rustshell.sh
```

## Architecture (`v0.6.0` Single-Process Actor Design)

- `src/config.rs` — Native read-only `RustDesk2.toml` and `peers/*.toml` discovery, redacted `ConnectionConfig`, `mcp-config` wrapper handshake (plus automatic legacy env-intercept fallback), and saved-peer enforcement.
- `src/net.rs` — Rendezvous handshake, direct-first TCP with full `hbbs` `RequestRelay` fallback, NaCl Curve25519/XSalsa20-Poly1305 E2E encryption, SHA-256 challenge-response login, Windows `OSLogin`, and `Terminal` / `FileTransfer` / `PortForward` targets.
- `src/terminal.rs` — Multi-`terminal_id` terminal channel, resident no-echo worker loops (POSIX `/bin/sh` + Windows PowerShell `-File` isolation), chunked `<=512`-char Base64 stdin framing, incremental $O(N)$ control-stripping `FrameStreamParser`, and cancel-safe `TerminalSessionPool`.
- `src/transfer.rs` — Native `FileAction::ReadDir` directory/file inspection, event-driven `push`/`pull` with remote-confirmed progress tracking, `spawn_blocking` single-pass SHA-256 + `FileSnapshot` mutation checks, live MCP progress callbacks, `overwrite` guard, and built-in verified `>4 GiB` tail chunk completion.
- `src/tunnel.rs` — Native `ConnType::PORT_FORWARD` TCP port-forwarding (`set_raw` bidirectional framing), preflight authentication, ephemeral port allocation, byte/connection metrics, and idle auto-retirement (`TunnelManager` + CLI `tunnel`).
- `src/mcp.rs` — Single-process stdio MCP server (`rmcp`) exposing 8 annotated tools with `CancellationToken` safety and `notifications/progress` streaming.
- `src/main.rs` — CLI entrypoint (`exec`, `push`, `pull`, `ls`, `devices`, `tunnel`, `mcp`, or interactive raw shell).

## Key Invariants

- **Zero credential exposure**: Passwords, server keys, and `os_pass` never appear in MCP tool schemas, responses, or `Debug` output.
- **No subprocess storms**: `rustshell mcp` manages all device sessions and TCP tunnels in-process using Tokio actors.
- **Cancellation & timeout isolation**: Cancelled or timed-out commands close only the active `terminal_id` (`CloseTerminal`) while keeping the authenticated connection reusable for `terminal_id + 1`. Interrupted commands are never replayed.
- **Safe large-file resume**: Transfers resume only on confirmed disconnects with persisted data progress (up to 32 times), and automatically complete `>4 GiB` tails via SHA-256-verified chunks when RustDesk's 32-bit resume offset stalls.
