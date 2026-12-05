use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use crossterm::event::{KeyCode, KeyModifiers};
use hbb_common::{
    log,
    message_proto::*,
    tokio::{self, time},
    Stream,
};
use serde::Serialize;
use std::{io::Write, path::PathBuf, time::Duration};
use tokio_util::sync::CancellationToken;

mod config;
mod mcp;
mod net;
mod terminal;
mod transfer;
mod tunnel;

use config::{
    default_rustdesk_dir, list_saved_devices_in_dir, parse_rendezvous_endpoint,
    read_rustdesk_server_config, ConnectionConfig, DEFAULT_RENDEZVOUS_PORT,
    INTERNAL_PRINT_CONFIG_ENV,
};
use net::{connect_and_authenticate, respond_to_test_delay, send_msg, ServiceTarget};
use terminal::execute_command_once;
use transfer::{pull_file_on_stream, push_file_on_stream, query_remote_path};

const APP_NAME: &str = "RustShell";
const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Serialize)]
struct CliExecResult {
    ok: bool,
    operation: &'static str,
    device_id: String,
    hostname: String,
    platform: String,
    exit_code: i32,
    stdout: String,
    stderr: String,
    duration_ms: u128,
    stage: &'static str,
}

#[derive(Parser, Debug)]
#[command(
    name = APP_NAME,
    version = APP_VERSION,
    about = "Cross-platform remote shell, file transfer, TCP tunneling, and MCP server via RustDesk protocol 1.4.9",
    after_help = "Environment variables (fallback when CLI arg not set):\n  \
                  RUSTSHELL_ID, RUSTSHELL_SERVER, RUSTSHELL_PORT, RUSTSHELL_KEY,\n  \
                  RUSTSHELL_PASSWORD, RUSTSHELL_PASSWORD_FILE,\n  \
                  RUSTSHELL_OS_USER, RUSTSHELL_OS_PASS,\n  \
                  RUSTSHELL_QUIT_KEY=(a-z), RUSTSHELL_DEBUG=(1|true), RUSTDESK_CONFIG_DIR\n\n  \
                  With no subcommand, RustShell opens an interactive terminal."
)]
struct Args {
    #[arg(short = 'i', long, default_value = "", help = "Remote RustDesk device ID")]
    id: String,
    #[arg(
        short = 's',
        long,
        default_value = "",
        help = "Rendezvous server host[:port] (falls back to local RustDesk2.toml)"
    )]
    server: String,
    #[arg(short = 'p', long, default_value_t = DEFAULT_RENDEZVOUS_PORT, help = "Rendezvous server port")]
    port: u16,
    #[arg(
        short = 'k',
        long,
        default_value = "",
        help = "Server public key (falls back to local RustDesk2.toml or built-in key)"
    )]
    key: String,
    #[arg(short = 'w', long, default_value = "", help = "Device password (prompts if omitted)")]
    password: String,
    #[arg(long, default_value = "", help = "Windows OS username for pre-login or elevated terminal")]
    os_user: String,
    #[arg(long, default_value = "", help = "Windows OS password for pre-login or elevated terminal")]
    os_pass: String,
    #[arg(short = 'd', long, default_value_t = false, help = "Enable debug logging")]
    debug: bool,
    #[arg(short = 'q', long, default_value_t = 'q', help = "Ctrl+<key> letter to exit interactive shell")]
    quit_key: char,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run one bounded command and print a structured JSON result.
    Exec {
        #[arg(long, default_value_t = 60)]
        timeout: u64,
        command: String,
    },
    /// Upload one local file to an exact path on the remote device.
    Push { local: PathBuf, remote: String },
    /// Download one remote file to an exact path on this device.
    Pull { remote: String, local: PathBuf },
    /// Inspect a remote directory or file over the RustDesk file channel.
    Ls {
        #[arg(long)]
        hidden: bool,
        #[arg(long)]
        json: bool,
        remote: String,
    },
    /// List saved RustDesk peers from local TOML configuration without connecting.
    Devices {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        rustdesk_dir: Option<PathBuf>,
    },
    /// Open a local TCP port-forward tunnel (`bind:local_port` -> `remote_host:remote_port`).
    Tunnel {
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
        local_port: u16,
        remote_host: String,
        remote_port: u16,
    },
    /// Serve single-process RustDesk tools over MCP stdio.
    Mcp {
        #[arg(long)]
        wrapper: Option<PathBuf>,
        #[arg(long)]
        rustdesk_dir: Option<PathBuf>,
        #[arg(long)]
        password_file: Option<PathBuf>,
    },
}

enum RunOutcome {
    Completed,
    Command(CliExecResult),
}

#[cfg(windows)]
mod win_console {
    extern "system" {
        pub fn GetStdHandle(nStdHandle: u32) -> isize;
        pub fn GetConsoleMode(handle: isize, mode: *mut u32) -> i32;
        pub fn SetConsoleMode(handle: isize, mode: u32) -> i32;
        pub fn SetConsoleCP(code_page: u32) -> i32;
        pub fn SetConsoleOutputCP(code_page: u32) -> i32;
    }
    pub const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    pub const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
    pub const DISABLE_NEWLINE_AUTO_RETURN: u32 = 0x0008;
}

struct ConsoleGuard;
impl ConsoleGuard {
    fn enable() -> Result<Self> {
        crossterm::terminal::enable_raw_mode().context("Failed to enable raw mode")?;
        #[cfg(windows)]
        unsafe {
            let handle = win_console::GetStdHandle(win_console::STD_OUTPUT_HANDLE);
            let mut mode: u32 = 0;
            if win_console::GetConsoleMode(handle, &mut mode) != 0 {
                win_console::SetConsoleMode(
                    handle,
                    mode | win_console::ENABLE_VIRTUAL_TERMINAL_PROCESSING
                        | win_console::DISABLE_NEWLINE_AUTO_RETURN,
                );
            }
        }
        Ok(Self)
    }
}
impl Drop for ConsoleGuard {
    fn drop(&mut self) {
        let _ = crossterm::terminal::disable_raw_mode();
    }
}

fn main() {
    if std::env::var_os(INTERNAL_PRINT_CONFIG_ENV).is_some_and(|v| v == "1") {
        if let Err(err) = config::print_internal_config_from_env() {
            eprintln!("Error: {err:#}");
            std::process::exit(1);
        }
        return;
    }

    #[cfg(windows)]
    unsafe {
        win_console::SetConsoleCP(65001);
        win_console::SetConsoleOutputCP(65001);
    }

    let mut args = Args::parse();

    if let Some(Command::Devices { json, rustdesk_dir }) = &args.command {
        let base_dir = rustdesk_dir.clone().unwrap_or_else(default_rustdesk_dir);
        let peers_dir = base_dir.join("peers");
        match list_saved_devices_in_dir(&peers_dir) {
            Ok(devices) => {
                if *json {
                    println!(
                        "{}",
                        serde_json::to_string(&devices).expect("serialize device list")
                    );
                } else if devices.is_empty() {
                    println!("No saved RustDesk devices found in {}", peers_dir.display());
                } else {
                    for dev in devices {
                        if dev.alias.is_empty() {
                            println!(
                                "{}\t{}\t{}\t{}",
                                dev.id, dev.hostname, dev.platform, dev.username
                            );
                        } else {
                            println!(
                                "{}\t{} ({})\t{}\t{}",
                                dev.id, dev.hostname, dev.alias, dev.platform, dev.username
                            );
                        }
                    }
                }
            }
            Err(err) => {
                eprintln!("Error: {err:#}");
                std::process::exit(1);
            }
        }
        return;
    }

    if let Some(Command::Mcp {
        wrapper,
        rustdesk_dir,
        password_file,
    }) = &args.command
    {
        let resolved_wrapper = wrapper
            .clone()
            .or_else(|| std::env::var_os("RUSTSHELL_WRAPPER").map(PathBuf::from));
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio multi-thread runtime");
        if let Err(error) = rt.block_on(mcp::serve(
            resolved_wrapper,
            rustdesk_dir.clone(),
            password_file.clone(),
        )) {
            eprintln!("Error: {error:#}");
            std::process::exit(1);
        }
        return;
    }

    // Populate CLI fallbacks from environment and local RustDesk2.toml
    if args.id.is_empty() {
        args.id = std::env::var("RUSTSHELL_ID").unwrap_or_default();
    }
    if args.server.is_empty() {
        args.server = std::env::var("RUSTSHELL_SERVER").unwrap_or_default();
    }
    let explicit_port = args.port != DEFAULT_RENDEZVOUS_PORT;
    if !explicit_port {
        if let Ok(v) = std::env::var("RUSTSHELL_PORT") {
            if let Ok(p) = v.parse() {
                args.port = p;
            }
        }
    }
    if !args.server.is_empty() {
        let (host, parsed_port) = parse_rendezvous_endpoint(&args.server, args.port);
        args.server = host;
        if !explicit_port {
            args.port = parsed_port;
        }
    }
    if args.key.is_empty() {
        args.key = std::env::var("RUSTSHELL_KEY").unwrap_or_default();
    }
    if args.server.is_empty() || args.key.is_empty() {
        if let Ok((toml_srv, toml_port, toml_key)) = read_rustdesk_server_config(&default_rustdesk_dir()) {
            if args.server.is_empty() && !toml_srv.is_empty() {
                args.server = toml_srv;
                if !explicit_port && std::env::var_os("RUSTSHELL_PORT").is_none() {
                    args.port = toml_port;
                }
            }
            if args.key.is_empty() && !toml_key.is_empty() {
                args.key = toml_key;
            }
        }
    }
    if !args.debug {
        args.debug = std::env::var("RUSTSHELL_DEBUG")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
    }
    if args.password.is_empty() {
        args.password = std::env::var("RUSTSHELL_PASSWORD").unwrap_or_default();
    }
    if args.password.is_empty() {
        if let Some(pw_file) = std::env::var_os("RUSTSHELL_PASSWORD_FILE") {
            if let Ok(raw) = std::fs::read_to_string(&pw_file) {
                args.password = raw.trim_end_matches(['\r', '\n']).to_owned();
            }
        }
    }
    if args.os_user.is_empty() {
        args.os_user = std::env::var("RUSTSHELL_OS_USER").unwrap_or_default();
    }
    if args.os_pass.is_empty() {
        args.os_pass = std::env::var("RUSTSHELL_OS_PASS").unwrap_or_default();
    }
    if args.quit_key == 'q' {
        if let Ok(v) = std::env::var("RUSTSHELL_QUIT_KEY") {
            if let Some(c) = v.chars().next() {
                args.quit_key = c;
            }
        }
    }

    if args.id.is_empty() {
        eprintln!("Error: --id or RUSTSHELL_ID is required");
        std::process::exit(1);
    }
    if args.server.is_empty() {
        eprintln!("Error: --server, RUSTSHELL_SERVER, or a configured RustDesk2.toml is required");
        std::process::exit(1);
    }
    if !args.quit_key.is_ascii_alphabetic() {
        eprintln!("Error: --quit-key must be an ASCII letter a-z");
        std::process::exit(1);
    }

    let log_level = if args.debug { "debug" } else { "info" };
    hbb_common::env_logger::init_from_env(
        hbb_common::env_logger::Env::default()
            .filter_or(hbb_common::env_logger::DEFAULT_FILTER_ENV, log_level),
    );

    let password = if args.password.is_empty() {
        match rpassword::prompt_password("Enter password: ") {
            Ok(p) => p,
            Err(e) => {
                eprintln!("Failed to read password: {e}");
                std::process::exit(1);
            }
        }
    } else {
        args.password
    };

    let cfg = ConnectionConfig {
        server: args.server,
        port: args.port,
        key: args.key,
        password,
        os_user: args.os_user,
        os_pass: args.os_pass,
        rustdesk_dir: None,
    };

    let use_multi_thread = matches!(args.command, Some(Command::Tunnel { .. }));
    let rt = if use_multi_thread {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime")
    } else {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio current-thread runtime")
    };

    match rt.block_on(run_cli(args.id, cfg, args.quit_key, args.command)) {
        Ok(RunOutcome::Completed) => {}
        Ok(RunOutcome::Command(result)) => {
            println!(
                "{}",
                serde_json::to_string(&result).expect("serialize command result")
            );
            if result.exit_code != 0 {
                let exit_code = if (1..=255).contains(&result.exit_code) {
                    result.exit_code
                } else {
                    1
                };
                std::process::exit(exit_code);
            }
        }
        Err(e) => {
            let _ = crossterm::terminal::disable_raw_mode();
            eprintln!("Error: {e:#}");
            std::process::exit(1);
        }
    }
}

async fn run_cli(
    device_id: String,
    cfg: ConnectionConfig,
    quit_key: char,
    command: Option<Command>,
) -> Result<RunOutcome> {
    match command {
        None => {
            let service_id = format!("ts_{}", uuid::Uuid::new_v4());
            let mut session =
                connect_and_authenticate(&device_id, &cfg, ServiceTarget::Terminal { service_id })
                    .await?;
            terminal_io_loop(&mut session.stream, &session.peer.platform, quit_key).await?;
            Ok(RunOutcome::Completed)
        }
        Some(Command::Exec { timeout, command }) => {
            let service_id = format!("ts_{}", uuid::Uuid::new_v4());
            let mut session =
                connect_and_authenticate(&device_id, &cfg, ServiceTarget::Terminal { service_id })
                    .await?;
            let captured =
                execute_command_once(&mut session, &command, Duration::from_secs(timeout)).await?;
            Ok(RunOutcome::Command(CliExecResult {
                ok: captured.exit_code == 0,
                operation: "exec",
                device_id,
                hostname: session.peer.hostname,
                platform: session.peer.platform,
                exit_code: captured.exit_code,
                stdout: captured.stdout,
                stderr: captured.stderr,
                duration_ms: captured.duration_ms,
                stage: "command_completed",
            }))
        }
        Some(Command::Push { local, remote }) => {
            let mut session =
                connect_and_authenticate(&device_id, &cfg, ServiceTarget::FileTransfer).await?;
            let cancel = CancellationToken::new();
            let stats = push_file_on_stream(
                &mut session.stream,
                1,
                local.clone(),
                remote.clone(),
                &session.peer.version,
                &cancel,
                None,
            )
            .await?;
            log::info!(
                "Uploaded {} bytes: {} -> {}",
                stats.bytes,
                local.display(),
                remote
            );
            Ok(RunOutcome::Completed)
        }
        Some(Command::Pull { remote, local }) => {
            let mut session =
                connect_and_authenticate(&device_id, &cfg, ServiceTarget::FileTransfer).await?;
            let cancel = CancellationToken::new();
            let stats = pull_file_on_stream(
                &mut session.stream,
                1,
                remote.clone(),
                local.clone(),
                &session.peer.version,
                &cancel,
                None,
            )
            .await?;
            log::info!(
                "Downloaded {} bytes: {} -> {}",
                stats.bytes,
                remote,
                local.display()
            );
            Ok(RunOutcome::Completed)
        }
        Some(Command::Ls {
            hidden,
            json,
            remote,
        }) => {
            let mut session =
                connect_and_authenticate(&device_id, &cfg, ServiceTarget::FileTransfer).await?;
            let cancel = CancellationToken::new();
            let (exists, kind, entry, entries) = query_remote_path(
                &mut session.stream,
                &session.peer.platform,
                &remote,
                hidden,
                &cancel,
            )
            .await?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&serde_json::json!({
                        "ok": exists,
                        "device_id": device_id,
                        "hostname": session.peer.hostname,
                        "platform": session.peer.platform,
                        "remote_path": remote,
                        "exists": exists,
                        "kind": kind,
                        "entry": entry,
                        "entries": entries
                    }))?
                );
            } else if !exists {
                bail!("Remote path does not exist: {remote}");
            } else if let Some(item) = entry {
                println!("{}\t{}\t{}", item.kind, item.size, item.name);
            } else {
                for item in entries {
                    println!("{}\t{}\t{}", item.kind, item.size, item.name);
                }
            }
            Ok(RunOutcome::Completed)
        }
        Some(Command::Tunnel {
            bind,
            local_port,
            remote_host,
            remote_port,
        }) => {
            tunnel::run_cli_tunnel(device_id, cfg, bind, local_port, remote_host, remote_port)
                .await?;
            Ok(RunOutcome::Completed)
        }
        Some(Command::Devices { .. } | Command::Mcp { .. }) => {
            unreachable!("Handled before remote connection setup")
        }
    }
}

fn key_event_to_bytes(code: KeyCode, modifiers: KeyModifiers) -> Vec<u8> {
    let ctrl = modifiers.contains(KeyModifiers::CONTROL);
    let alt = modifiers.contains(KeyModifiers::ALT);
    match code {
        KeyCode::Char(c) => {
            if ctrl {
                let c_lower = c.to_ascii_lowercase();
                if c_lower.is_ascii_lowercase() {
                    vec![(c_lower as u8) - b'a' + 1]
                } else {
                    match c_lower {
                        '[' => vec![0x1b],
                        ']' => vec![0x1d],
                        '\\' => vec![0x1c],
                        '^' => vec![0x1e],
                        _ => vec![c as u8],
                    }
                }
            } else if alt {
                let mut v = vec![0x1b];
                let mut buf = [0u8; 4];
                let s = c.encode_utf8(&mut buf);
                v.extend_from_slice(s.as_bytes());
                v
            } else {
                let mut buf = [0u8; 4];
                let s = c.encode_utf8(&mut buf);
                s.as_bytes().to_vec()
            }
        }
        KeyCode::Enter => vec![b'\r'],
        KeyCode::Backspace => vec![0x7f],
        KeyCode::Tab => vec![b'\t'],
        KeyCode::Esc => vec![0x1b],
        KeyCode::Up => vec![0x1b, b'[', b'A'],
        KeyCode::Down => vec![0x1b, b'[', b'B'],
        KeyCode::Right => vec![0x1b, b'[', b'C'],
        KeyCode::Left => vec![0x1b, b'[', b'D'],
        KeyCode::Home => vec![0x1b, b'[', b'H'],
        KeyCode::End => vec![0x1b, b'[', b'F'],
        KeyCode::PageUp => vec![0x1b, b'[', b'5', b'~'],
        KeyCode::PageDown => vec![0x1b, b'[', b'6', b'~'],
        KeyCode::Delete => vec![0x1b, b'[', b'3', b'~'],
        KeyCode::Insert => vec![0x1b, b'[', b'2', b'~'],
        KeyCode::F(1) => vec![0x1b, b'O', b'P'],
        KeyCode::F(2) => vec![0x1b, b'O', b'Q'],
        KeyCode::F(3) => vec![0x1b, b'O', b'R'],
        KeyCode::F(4) => vec![0x1b, b'O', b'S'],
        KeyCode::F(5) => vec![0x1b, b'[', b'1', b'5', b'~'],
        KeyCode::F(6) => vec![0x1b, b'[', b'1', b'7', b'~'],
        KeyCode::F(7) => vec![0x1b, b'[', b'1', b'8', b'~'],
        KeyCode::F(8) => vec![0x1b, b'[', b'1', b'9', b'~'],
        KeyCode::F(9) => vec![0x1b, b'[', b'2', b'0', b'~'],
        KeyCode::F(10) => vec![0x1b, b'[', b'2', b'1', b'~'],
        KeyCode::F(11) => vec![0x1b, b'[', b'2', b'3', b'~'],
        KeyCode::F(12) => vec![0x1b, b'[', b'2', b'4', b'~'],
        _ => vec![],
    }
}

fn write_stdout(data: &[u8]) {
    let mut stdout = std::io::stdout();
    stdout.write_all(data).ok();
    stdout.flush().ok();
}

fn poll_key_event() -> Option<Vec<u8>> {
    use crossterm::event::{self, Event, KeyEventKind};
    if !event::poll(Duration::from_millis(0)).unwrap_or(false) {
        return None;
    }
    match event::read() {
        Ok(Event::Key(key_event)) if key_event.kind != KeyEventKind::Release => {
            Some(key_event_to_bytes(key_event.code, key_event.modifiers))
        }
        _ => None,
    }
}

async fn terminal_io_loop(conn: &mut Stream, remote_platform: &str, quit_key: char) -> Result<()> {
    use hbb_common::protobuf::Message as ProtoMessage;

    let _guard = ConsoleGuard::enable()?;
    let (cols, rows) = crossterm::terminal::size().context("Failed to get terminal size")?;
    let terminal_id: i32 = 0;

    {
        let mut action = TerminalAction::new();
        action.set_open(OpenTerminal {
            terminal_id,
            rows: rows as u32,
            cols: cols as u32,
            ..Default::default()
        });
        let mut msg = Message::new();
        msg.set_terminal_action(action);
        send_msg(conn, &msg, "open_terminal").await?;
    }

    let mut input_timer = time::interval(Duration::from_millis(20));
    let mut keepalive = time::interval(Duration::from_secs(15));
    let mut terminal_opened = false;
    let mut locale_injected = false;
    let mut last_cols = cols;
    let mut last_rows = rows;

    loop {
        tokio::select! {
            _ = keepalive.tick() => {
                if terminal_opened {
                    conn.send(&Message::new()).await.ok();
                }
            }
            res = conn.next() => {
                let bytes = match res {
                    Some(Ok(b)) => b,
                    Some(Err(e)) => {
                        log::error!("Stream error: {e}");
                        break;
                    }
                    None => {
                        log::info!("Connection closed by peer");
                        break;
                    }
                };
                let msg_in = match Message::parse_from_bytes(&bytes) {
                    Ok(m) => m,
                    Err(e) => {
                        log::error!("Parse error: {e}");
                        continue;
                    }
                };
                match msg_in.union {
                    Some(message::Union::TerminalResponse(resp)) => {
                        use terminal_response::Union;
                        match resp.union {
                            Some(Union::Opened(o)) => {
                                terminal_opened = o.success;
                                if !o.success {
                                    bail!("Terminal open failed: {}", o.message);
                                }
                                log::info!("Shell started (pid: {})", o.pid);
                            }
                            Some(Union::Data(data)) => {
                                let output = if data.compressed {
                                    hbb_common::compress::decompress(&data.data)
                                } else {
                                    data.data.to_vec()
                                };
                                write_stdout(&output);
                            }
                            Some(Union::Closed(c)) => {
                                log::info!("Terminal closed (exit code: {})", c.exit_code);
                                return Ok(());
                            }
                            Some(Union::Error(e)) => bail!("Terminal error: {}", e.message),
                            _ => {}
                        }
                    }
                    Some(message::Union::TestDelay(delay)) => {
                        respond_to_test_delay(conn, delay).await?;
                    }
                    Some(message::Union::Hash(_)) => {}
                    _ => {}
                }
            }
            _ = input_timer.tick() => {
                if terminal_opened && !locale_injected {
                    locale_injected = true;
                    let hint = if remote_platform.eq_ignore_ascii_case("Windows") {
                        "\n  | Tip: If CJK chars display incorrectly, run:\n  |   cmd /c \"chcp 65001 >nul 2>&1\"\n"
                    } else {
                        "\n  | Tip: If CJK chars display incorrectly, run:\n  |   export LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8\n"
                    };
                    eprintln!("{hint}");
                }

                if let Ok((nc, nr)) = crossterm::terminal::size() {
                    if (nc != last_cols || nr != last_rows) && terminal_opened {
                        let mut a = TerminalAction::new();
                        a.set_resize(ResizeTerminal {
                            terminal_id,
                            rows: nr as u32,
                            cols: nc as u32,
                            ..Default::default()
                        });
                        let mut m = Message::new();
                        m.set_terminal_action(a);
                        conn.send(&m).await.ok();
                        last_cols = nc;
                        last_rows = nr;
                    }
                }
                while let Some(data) = poll_key_event() {
                    if data.is_empty() {
                        continue;
                    }
                    let quit_byte = (quit_key.to_ascii_lowercase() as u8) - b'a' + 1;
                    if data == [quit_byte] {
                        if terminal_opened {
                            let mut a = TerminalAction::new();
                            a.set_close(CloseTerminal {
                                terminal_id,
                                ..Default::default()
                            });
                            let mut m = Message::new();
                            m.set_terminal_action(a);
                            conn.send(&m).await.ok();
                        }
                        return Ok(());
                    }
                    if terminal_opened {
                        let mut a = TerminalAction::new();
                        a.set_data(TerminalData {
                            terminal_id,
                            data: data.into(),
                            compressed: false,
                            ..Default::default()
                        });
                        let mut m = Message::new();
                        m.set_terminal_action(a);
                        conn.send(&m).await.ok();
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_subcommand_keeps_terminal_mode() {
        let args =
            Args::try_parse_from(["rustshell", "--id", "123", "--server", "example.test"]).unwrap();
        assert!(args.command.is_none());
    }

    #[test]
    fn parses_os_login_flags() {
        let args = Args::try_parse_from([
            "rustshell",
            "--id",
            "123",
            "--server",
            "example.test",
            "--os-user",
            "Administrator",
            "--os-pass",
            "secret",
        ])
        .unwrap();
        assert_eq!(args.os_user, "Administrator");
        assert_eq!(args.os_pass, "secret");
    }

    #[test]
    fn parses_push_pull_exec_ls_devices_tunnel_and_mcp() {
        let push = Args::try_parse_from([
            "rustshell",
            "-i",
            "123",
            "push",
            "local.txt",
            "C:\\Temp\\remote.txt",
        ])
        .unwrap();
        assert!(matches!(push.command, Some(Command::Push { .. })));

        let pull = Args::try_parse_from([
            "rustshell",
            "-i",
            "123",
            "pull",
            "/tmp/remote.txt",
            "local.txt",
        ])
        .unwrap();
        assert!(matches!(pull.command, Some(Command::Pull { .. })));

        let exec = Args::try_parse_from([
            "rustshell",
            "-i",
            "123",
            "exec",
            "--timeout",
            "12",
            "uname -a",
        ])
        .unwrap();
        assert!(matches!(exec.command, Some(Command::Exec { timeout: 12, .. })));

        let ls = Args::try_parse_from(["rustshell", "-i", "123", "ls", "--json", "/var/log"])
            .unwrap();
        assert!(matches!(ls.command, Some(Command::Ls { json: true, .. })));

        let devs = Args::try_parse_from(["rustshell", "devices", "--json"]).unwrap();
        assert!(matches!(devs.command, Some(Command::Devices { json: true, .. })));

        let tun = Args::try_parse_from([
            "rustshell",
            "-i",
            "123",
            "tunnel",
            "18080",
            "127.0.0.1",
            "8080",
        ])
        .unwrap();
        assert!(matches!(
            tun.command,
            Some(Command::Tunnel {
                local_port: 18080,
                remote_port: 8080,
                ..
            })
        ));

        let mcp = Args::try_parse_from(["rustshell", "mcp"]).unwrap();
        assert!(matches!(mcp.command, Some(Command::Mcp { .. })));
    }

    #[test]
    fn app_and_rustdesk_protocol_versions_are_independent() {
        assert_eq!(APP_VERSION, "0.6.0");
        assert_eq!(net::RUSTDESK_PROTOCOL_VERSION, "1.4.9");
    }
}
