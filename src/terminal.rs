use crate::{
    config::{ConnectionConfig, McpConfigProvider},
    net::{
        connect_and_authenticate, peer_from_login_response, recv_raw, respond_to_test_delay,
        send_msg, AuthenticatedSession, ServiceTarget,
    },
};
use anyhow::{bail, Context, Result};
use base64::Engine;
use hbb_common::{
    config::CONNECT_TIMEOUT,
    log,
    message_proto::*,
    protobuf::Message as ProtoMessage,
    tokio::{self, time},
    Stream,
};
use serde::Serialize;
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio_util::sync::CancellationToken;

pub const MAX_EXEC_TIMEOUT_SECONDS: u64 = 300;
pub const MAX_COMMAND_BYTES: usize = 64 * 1024;
pub const MAX_EXEC_CAPTURE_BYTES: usize = 16 * 1024 * 1024;
pub const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
pub const SESSION_START_FAILURE_COOLDOWN: Duration = Duration::from_secs(10);
const WORKER_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(20);
const STDIN_LINE_CHUNK_CHARS: usize = 192;

#[derive(Clone, Debug, Serialize)]
pub struct ExecOutcome {
    pub ok: bool,
    pub operation: &'static str,
    pub device_id: String,
    pub hostname: String,
    pub platform: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u128,
    pub stage: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timed_out: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_complete: Option<bool>,
    pub replayed: bool,
    pub session_channel: &'static str,
    pub session_reused: bool,
    pub terminal_reused: bool,
    pub via_relay: bool,
    pub reconnect_on_next_call: bool,
    pub connection_policy: &'static str,
}

#[derive(Debug)]
pub struct CapturedCommand {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u128,
}

#[derive(Debug)]
enum ExecFailure {
    TimedOut { timeout_seconds: u64, duration_ms: u128 },
    OutputOverflow { limit_bytes: usize, duration_ms: u128 },
    Cancelled,
    Disconnected { error: anyhow::Error, duration_ms: u128 },
}

#[derive(Clone, Copy, Debug, Default)]
enum EscapeState {
    #[default]
    Normal,
    Escape,
    Csi,
    Osc,
    OscEscape,
}

/// Incremental, O(N) terminal control-sequence stripper and frame matcher.
/// Strips CSI/OSC sequences, control bytes, and ASCII whitespace across arbitrary
/// PTY chunk boundaries so ConPTY cursor redraws or 4096-column wraps inside
/// markers (`__RS_RES_<id>__` or `:END`) never corrupt frame boundaries.
#[derive(Default)]
pub struct FrameStreamParser {
    state: EscapeState,
    compact: Vec<u8>,
}

impl FrameStreamParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        self.compact.clear();
    }

    pub fn push_bytes(&mut self, bytes: &[u8], max_bytes: usize) -> std::result::Result<(), usize> {
        for &byte in bytes {
            self.state = match self.state {
                EscapeState::Normal => match byte {
                    0x1b => EscapeState::Escape,
                    b' ' | b'\t' | b'\r' | b'\n' => EscapeState::Normal,
                    0x00..=0x1f | 0x7f => EscapeState::Normal,
                    _ => {
                        if self.compact.len() >= max_bytes {
                            return Err(max_bytes);
                        }
                        self.compact.push(byte);
                        EscapeState::Normal
                    }
                },
                EscapeState::Escape => match byte {
                    b'[' => EscapeState::Csi,
                    b']' => EscapeState::Osc,
                    _ => EscapeState::Normal,
                },
                EscapeState::Csi => {
                    if (0x40..=0x7e).contains(&byte) {
                        EscapeState::Normal
                    } else {
                        EscapeState::Csi
                    }
                }
                EscapeState::Osc => match byte {
                    0x07 => EscapeState::Normal,
                    0x1b => EscapeState::OscEscape,
                    _ => EscapeState::Osc,
                },
                EscapeState::OscEscape => {
                    if byte == b'\\' {
                        EscapeState::Normal
                    } else {
                        EscapeState::Osc
                    }
                }
            };
        }
        Ok(())
    }

    pub fn take_ready_marker(&mut self, ready_token: &str) -> bool {
        let needle = ready_token.as_bytes();
        if let Some(pos) = find_subslice(&self.compact, needle) {
            let drain_end = pos + needle.len();
            self.compact.drain(..drain_end);
            true
        } else {
            false
        }
    }

    pub fn try_take_response(&mut self, req_id: &str) -> Result<Option<(i32, String, String)>> {
        if !self.compact.ends_with(b":END") && find_subslice(&self.compact, b":END").is_none() {
            return Ok(None);
        }
        let prefix = format!("__RS_RES_{req_id}__:");
        let prefix_bytes = prefix.as_bytes();
        let Some(start) = rfind_subslice(&self.compact, prefix_bytes) else {
            return Ok(None);
        };
        let payload_start = start + prefix_bytes.len();
        let rest = &self.compact[payload_start..];
        let Some(end_rel) = find_subslice(rest, b":END") else {
            return Ok(None);
        };
        let frame = std::str::from_utf8(&rest[..end_rel])
            .context("[exec_parse] non-ASCII bytes in framed response")?;
        let mut fields = frame.splitn(3, ':');
        let (Some(code_str), Some(stdout_b64), Some(stderr_b64)) =
            (fields.next(), fields.next(), fields.next())
        else {
            return Ok(None);
        };
        let exit_code: i32 = code_str
            .parse()
            .context("[exec_parse] invalid integer exit code in frame")?;
        let stdout_bytes = base64::engine::general_purpose::STANDARD
            .decode(stdout_b64)
            .context("[exec_parse] invalid stdout base64")?;
        let stderr_bytes = base64::engine::general_purpose::STANDARD
            .decode(stderr_b64)
            .context("[exec_parse] invalid stderr base64")?;

        let consume_until = payload_start + end_rel + b":END".len();
        self.compact.drain(..consume_until);

        Ok(Some((
            exit_code,
            String::from_utf8_lossy(&stdout_bytes).into_owned(),
            String::from_utf8_lossy(&stderr_bytes).into_owned(),
        )))
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn rfind_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

pub fn validate_exec_request(command: &str, timeout: Duration) -> Result<()> {
    if timeout.is_zero() || timeout > Duration::from_secs(MAX_EXEC_TIMEOUT_SECONDS) {
        bail!("Exec timeout must be between 1 and {MAX_EXEC_TIMEOUT_SECONDS} seconds");
    }
    if command.trim().is_empty() {
        bail!("Exec command cannot be empty");
    }
    if command.len() > MAX_COMMAND_BYTES {
        bail!("Exec command exceeds the {MAX_COMMAND_BYTES}-byte limit");
    }
    Ok(())
}

/// Standalone one-shot command execution for `rustshell exec`.
pub async fn execute_command_once(
    session: &mut AuthenticatedSession,
    command: &str,
    timeout: Duration,
) -> Result<CapturedCommand> {
    validate_exec_request(command, timeout)?;
    let terminal_id = 0;
    let mut parser = FrameStreamParser::new();
    open_and_bootstrap_worker(
        &mut session.stream,
        &session.peer.platform,
        terminal_id,
        &mut parser,
    )
    .await?;

    let is_win = is_windows_platform(&session.peer.platform);
    let cancel = CancellationToken::new();
    let res = run_command_in_worker(
        &mut session.stream,
        is_win,
        terminal_id,
        &mut parser,
        command,
        timeout,
        &cancel,
    )
    .await;
    close_terminal(&mut session.stream, terminal_id).await.ok();

    match res {
        Ok(captured) => Ok(captured),
        Err(ExecFailure::TimedOut {
            timeout_seconds, ..
        }) => bail!("[exec_wait_result] timeout after {timeout_seconds} seconds"),
        Err(ExecFailure::OutputOverflow { limit_bytes, .. }) => {
            bail!("[exec_capture] terminal output exceeded {limit_bytes} bytes")
        }
        Err(ExecFailure::Cancelled) => bail!("[exec_wait_result] command cancelled"),
        Err(ExecFailure::Disconnected { error, .. }) => Err(error),
    }
}

async fn open_and_bootstrap_worker(
    conn: &mut Stream,
    remote_platform: &str,
    terminal_id: i32,
    parser: &mut FrameStreamParser,
) -> Result<()> {
    parser.clear();
    let mut action = TerminalAction::new();
    action.set_open(OpenTerminal {
        terminal_id,
        rows: 40,
        cols: 4096,
        ..Default::default()
    });
    let mut message = Message::new();
    message.set_terminal_action(action);
    send_msg(conn, &message, "exec_open_terminal").await?;

    let open_deadline = time::Instant::now() + Duration::from_millis(CONNECT_TIMEOUT);
    loop {
        let bytes = time::timeout_at(open_deadline, recv_raw(conn, "exec_wait_terminal_open"))
            .await
            .context("[exec_wait_terminal_open] timeout")??;
        let message = Message::parse_from_bytes(&bytes)
            .context("[exec_wait_terminal_open] invalid message")?;
        match message.union {
            Some(message::Union::TerminalResponse(response)) => {
                use terminal_response::Union;
                match response.union {
                    Some(Union::Opened(opened)) if opened.terminal_id == terminal_id => {
                        if !opened.success {
                            bail!("Terminal open failed: {}", opened.message);
                        }
                        break;
                    }
                    Some(Union::Closed(closed)) if closed.terminal_id == terminal_id => {
                        bail!(
                            "Terminal closed while opening (session exit code: {})",
                            closed.exit_code
                        );
                    }
                    Some(Union::Error(error)) if error.terminal_id == terminal_id => {
                        bail!("Terminal error: {}", error.message);
                    }
                    _ => {}
                }
            }
            Some(message::Union::TestDelay(delay)) => {
                respond_to_test_delay(conn, delay).await?;
            }
            Some(message::Union::LoginResponse(response)) => {
                peer_from_login_response(response)?;
            }
            Some(message::Union::MessageBox(msg)) if msg.msgtype == "error" => {
                bail!("Remote terminal failed: {}", msg.text);
            }
            _ => {}
        }
    }

    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let is_win = is_windows_platform(remote_platform);
    let ready_deadline = time::Instant::now() + WORKER_BOOTSTRAP_TIMEOUT;

    if is_win {
        let stage1_token = format!("__RS_S1_{nonce}__");
        let stage1_cmd = windows_worker_bootstrap_command(&nonce);
        send_terminal_line(conn, terminal_id, stage1_cmd.as_bytes()).await?;
        wait_for_terminal_token(
            conn,
            terminal_id,
            parser,
            &stage1_token,
            ready_deadline,
            "exec_wait_stage1_ready",
        )
        .await?;

        let worker_b64 = base64::engine::general_purpose::STANDARD
            .encode(windows_worker_loop_script(&nonce).as_bytes());
        let mut stage2_payload = String::with_capacity(worker_b64.len() + 64);
        for chunk in worker_b64.as_bytes().chunks(STDIN_LINE_CHUNK_CHARS) {
            let line = std::str::from_utf8(chunk).expect("base64 is ASCII");
            stage2_payload.push_str(line);
            stage2_payload.push('\r');
        }
        stage2_payload.push_str("__RS_S1_END__\r");
        send_chunked_terminal_bytes(
            conn,
            true,
            terminal_id,
            stage2_payload.as_bytes(),
            "exec_send_stage2_worker",
        )
        .await?;
    } else {
        let bootstrap = posix_worker_bootstrap_command(&nonce);
        send_terminal_line(conn, terminal_id, bootstrap.as_bytes()).await?;
    }

    let ready_token = format!("__RS_RDY_{nonce}__");
    wait_for_terminal_token(
        conn,
        terminal_id,
        parser,
        &ready_token,
        ready_deadline,
        "exec_wait_worker_ready",
    )
    .await
}

async fn wait_for_terminal_token(
    conn: &mut Stream,
    terminal_id: i32,
    parser: &mut FrameStreamParser,
    token: &str,
    deadline: time::Instant,
    step: &str,
) -> Result<()> {
    loop {
        let bytes = time::timeout_at(deadline, recv_raw(conn, step))
            .await
            .with_context(|| format!("[{step}] worker shell did not become ready in 20s"))??;
        let message =
            Message::parse_from_bytes(&bytes).with_context(|| format!("[{step}] invalid message"))?;
        match message.union {
            Some(message::Union::TerminalResponse(response)) => {
                use terminal_response::Union;
                match response.union {
                    Some(Union::Data(data)) if data.terminal_id == terminal_id => {
                        let raw = decompress_terminal_data(&data);
                        parser
                            .push_bytes(&raw, MAX_EXEC_CAPTURE_BYTES)
                            .map_err(|limit| {
                                anyhow::anyhow!("Worker bootstrap output exceeded {limit} bytes")
                            })?;
                        if parser.take_ready_marker(token) {
                            return Ok(());
                        }
                    }
                    Some(Union::Closed(closed)) if closed.terminal_id == terminal_id => {
                        bail!(
                            "Terminal closed during worker startup (exit code: {})",
                            closed.exit_code
                        );
                    }
                    Some(Union::Error(error)) if error.terminal_id == terminal_id => {
                        bail!("Terminal error during worker startup: {}", error.message);
                    }
                    _ => {}
                }
            }
            Some(message::Union::TestDelay(delay)) => {
                respond_to_test_delay(conn, delay).await?;
            }
            Some(message::Union::LoginResponse(response)) => {
                peer_from_login_response(response)?;
            }
            Some(message::Union::MessageBox(msg)) if msg.msgtype == "error" => {
                bail!("Remote terminal rejected worker startup: {}", msg.text);
            }
            _ => {}
        }
    }
}

async fn run_command_in_worker(
    conn: &mut Stream,
    is_windows: bool,
    terminal_id: i32,
    parser: &mut FrameStreamParser,
    command: &str,
    timeout: Duration,
    cancel: &CancellationToken,
) -> std::result::Result<CapturedCommand, ExecFailure> {
    let req_id = uuid::Uuid::new_v4().simple().to_string();
    let encoded_cmd = base64::engine::general_purpose::STANDARD.encode(command.as_bytes());
    let started = Instant::now();
    let deadline = time::Instant::now() + timeout;

    // Frame command in <=512-byte Base64 lines so POSIX MAX_CANON (1024 on macOS)
    // and Windows ConPTY line buffers are never overflowed regardless of script size.
    if let Err(error) =
        send_framed_worker_request(conn, is_windows, terminal_id, &req_id, &encoded_cmd).await
    {
        return Err(ExecFailure::Disconnected {
            error,
            duration_ms: started.elapsed().as_millis(),
        });
    }

    let mut keepalive = time::interval_at(
        time::Instant::now() + Duration::from_secs(15),
        Duration::from_secs(15),
    );

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return Err(ExecFailure::Cancelled);
            }
            _ = time::sleep_until(deadline) => {
                return Err(ExecFailure::TimedOut {
                    timeout_seconds: timeout.as_secs(),
                    duration_ms: started.elapsed().as_millis(),
                });
            }
            _ = keepalive.tick() => {
                if let Err(error) = conn.send(&Message::new()).await {
                    return Err(ExecFailure::Disconnected {
                        error: error.context("[exec_keepalive] failed to send keepalive"),
                        duration_ms: started.elapsed().as_millis(),
                    });
                }
            }
            incoming = conn.next() => {
                let bytes = match incoming {
                    Some(Ok(bytes)) => bytes,
                    Some(Err(err)) => {
                        return Err(ExecFailure::Disconnected {
                            error: anyhow::anyhow!("[exec_wait_result] stream error: {err}"),
                            duration_ms: started.elapsed().as_millis(),
                        });
                    }
                    None => {
                        return Err(ExecFailure::Disconnected {
                            error: anyhow::anyhow!("[exec_wait_result] connection closed by peer"),
                            duration_ms: started.elapsed().as_millis(),
                        });
                    }
                };
                let message = match Message::parse_from_bytes(&bytes) {
                    Ok(m) => m,
                    Err(err) => {
                        return Err(ExecFailure::Disconnected {
                            error: anyhow::Error::new(err).context("[exec_wait_result] invalid protobuf message"),
                            duration_ms: started.elapsed().as_millis(),
                        });
                    }
                };
                match message.union {
                    Some(message::Union::TerminalResponse(response)) => {
                        use terminal_response::Union;
                        match response.union {
                            Some(Union::Data(data)) if data.terminal_id == terminal_id => {
                                let raw = decompress_terminal_data(&data);
                                if let Err(limit_bytes) = parser.push_bytes(&raw, MAX_EXEC_CAPTURE_BYTES) {
                                    return Err(ExecFailure::OutputOverflow {
                                        limit_bytes,
                                        duration_ms: started.elapsed().as_millis(),
                                    });
                                }
                                match parser.try_take_response(&req_id) {
                                    Ok(Some((exit_code, stdout, stderr))) => {
                                        return Ok(CapturedCommand {
                                            exit_code,
                                            stdout,
                                            stderr,
                                            duration_ms: started.elapsed().as_millis(),
                                        });
                                    }
                                    Ok(None) => {}
                                    Err(error) => {
                                        return Err(ExecFailure::Disconnected {
                                            error,
                                            duration_ms: started.elapsed().as_millis(),
                                        });
                                    }
                                }
                            }
                            Some(Union::Closed(closed)) if closed.terminal_id == terminal_id => {
                                return Err(ExecFailure::Disconnected {
                                    error: anyhow::anyhow!(
                                        "[exec_wait_result] terminal closed before result (exit code: {})",
                                        closed.exit_code
                                    ),
                                    duration_ms: started.elapsed().as_millis(),
                                });
                            }
                            Some(Union::Error(error)) if error.terminal_id == terminal_id => {
                                return Err(ExecFailure::Disconnected {
                                    error: anyhow::anyhow!("Terminal error: {}", error.message),
                                    duration_ms: started.elapsed().as_millis(),
                                });
                            }
                            _ => {}
                        }
                    }
                    Some(message::Union::TestDelay(delay)) => {
                        if let Err(error) = respond_to_test_delay(conn, delay).await {
                            return Err(ExecFailure::Disconnected {
                                error,
                                duration_ms: started.elapsed().as_millis(),
                            });
                        }
                    }
                    Some(message::Union::LoginResponse(response)) => {
                        if let Err(error) = peer_from_login_response(response) {
                            return Err(ExecFailure::Disconnected {
                                error,
                                duration_ms: started.elapsed().as_millis(),
                            });
                        }
                    }
                    Some(message::Union::MessageBox(msg)) if msg.msgtype == "error" => {
                        return Err(ExecFailure::Disconnected {
                            error: anyhow::anyhow!("Remote command failed: {}", msg.text),
                            duration_ms: started.elapsed().as_millis(),
                        });
                    }
                    _ => {}
                }
            }
        }
    }
}

async fn send_framed_worker_request(
    conn: &mut Stream,
    is_windows: bool,
    terminal_id: i32,
    req_id: &str,
    encoded_cmd: &str,
) -> Result<()> {
    // On POSIX PTYs, interactive shells like zsh may leave `-icrnl` set before exec;
    // `\n` (0x0A) is universally recognized by `read -r` regardless of `icrnl`/`icanon`.
    // On Windows ConPTY (`ENABLE_LINE_INPUT`), `\r` synthesizes VK_RETURN -> `\r\n`, and
    // `STDIN_LINE_CHUNK_CHARS = 192` stays safely under .NET Framework's 254-char Console.In buffer.
    let eol = if is_windows { '\r' } else { '\n' };
    let mut payload = String::with_capacity(encoded_cmd.len() + 128);
    payload.push_str("__RS_BEGIN__ ");
    payload.push_str(req_id);
    payload.push(eol);

    for chunk in encoded_cmd.as_bytes().chunks(STDIN_LINE_CHUNK_CHARS) {
        let s = std::str::from_utf8(chunk).expect("base64 is ASCII");
        payload.push_str(s);
        payload.push(eol);
    }

    payload.push_str("__RS_EXEC__ ");
    payload.push_str(req_id);
    payload.push(eol);

    send_chunked_terminal_bytes(
        conn,
        is_windows,
        terminal_id,
        payload.as_bytes(),
        "exec_send_worker_request",
    )
    .await
}

async fn send_chunked_terminal_bytes(
    conn: &mut Stream,
    is_windows: bool,
    terminal_id: i32,
    bytes: &[u8],
    step: &str,
) -> Result<()> {
    // Windows ConPTY maintains a fixed ~4096-record INPUT_RECORD queue; pacing large writes
    // in <=1024-byte chunks prevents ConPTY from dropping input characters on large scripts.
    let chunk_limit = if is_windows { 1024 } else { 16 * 1024 };
    let mut iter = bytes.chunks(chunk_limit).peekable();
    while let Some(chunk) = iter.next() {
        let mut action = TerminalAction::new();
        action.set_data(TerminalData {
            terminal_id,
            data: chunk.to_vec().into(),
            compressed: false,
            ..Default::default()
        });
        let mut msg = Message::new();
        msg.set_terminal_action(action);
        send_msg(conn, &msg, step).await?;
        if is_windows && iter.peek().is_some() {
            time::sleep(Duration::from_millis(3)).await;
        }
    }
    Ok(())
}

async fn send_terminal_line(conn: &mut Stream, terminal_id: i32, line: &[u8]) -> Result<()> {
    let mut data = Vec::with_capacity(line.len() + 1);
    data.extend_from_slice(line);
    data.push(b'\r');
    let mut action = TerminalAction::new();
    action.set_data(TerminalData {
        terminal_id,
        data: data.into(),
        compressed: false,
        ..Default::default()
    });
    let mut message = Message::new();
    message.set_terminal_action(action);
    send_msg(conn, &message, "exec_send_bootstrap").await
}

pub async fn close_terminal(conn: &mut Stream, terminal_id: i32) -> Result<()> {
    let mut action = TerminalAction::new();
    action.set_close(CloseTerminal {
        terminal_id,
        ..Default::default()
    });
    let mut message = Message::new();
    message.set_terminal_action(action);
    send_msg(conn, &message, "exec_close_terminal").await
}

fn decompress_terminal_data(data: &TerminalData) -> Vec<u8> {
    if data.compressed {
        hbb_common::compress::decompress(&data.data)
    } else {
        data.data.to_vec()
    }
}

pub fn is_windows_platform(platform: &str) -> bool {
    platform.to_ascii_lowercase().contains("windows")
}

/// POSIX resident worker bootstrap (~620 bytes on a single line with zero inner single
/// quotes, well below macOS MAX_CANON=1024, compatible with sh/bash/zsh/fish/csh).
pub fn posix_worker_bootstrap_command(nonce: &str) -> String {
    format!(
        "exec /bin/sh -c 'stty -echo icrnl 2>/dev/null; unset HISTFILE; PS1=; PS2=; \
export LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8; \
if printf \"\" | base64 -d >/dev/null 2>&1; then __bd=-d; else __bd=-D; fi; \
printf \"\\n__RS_RDY_%s__\\n\" \"{nonce}\"; \
__b=; __id=; __cr=$(printf \"\\r\"); \
while IFS= read -r __l; do \
__l=${{__l%\"$__cr\"}}; \
case \"$__l\" in \
__RS_BEGIN__\\ *) __id=${{__l#__RS_BEGIN__ }}; __b=;; \
__RS_EXEC__\\ *) \
__s=$(mktemp \"${{TMPDIR:-/tmp}}/rs-s.XXXXXX\"); \
__o=$(mktemp \"${{TMPDIR:-/tmp}}/rs-o.XXXXXX\"); \
__e=$(mktemp \"${{TMPDIR:-/tmp}}/rs-e.XXXXXX\"); \
printf \"%s\" \"$__b\" | base64 \"$__bd\" >\"$__s\"; \
/bin/sh \"$__s\" </dev/null >\"$__o\" 2>\"$__e\"; __c=$?; \
printf \"\\n__RS_RES_%s__:%s:\" \"$__id\" \"$__c\"; \
base64 <\"$__o\" | tr -d \"\\r\\n \"; printf \":\"; \
base64 <\"$__e\" | tr -d \"\\r\\n \"; \
rm -f \"$__s\" \"$__o\" \"$__e\"; \
printf \":END\\n\"; __id=; __b=;; \
*) [ -n \"$__id\" ] && __b=\"$__b$__l\";; \
esac; \
done'"
    )
}

pub fn posix_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

/// Compact Stage-1 Windows PowerShell loader (~1.0 KB total line length, well below
/// Windows ConPTY's 4096-record input queue and cmd.exe's 8191-byte limit). Streams
/// the Stage-2 resident worker over UTF-8 Base64 stdin lines after confirming S1 ready.
pub fn windows_worker_bootstrap_command(nonce: &str) -> String {
    let stage1 = format!(
        "$u=New-Object Text.UTF8Encoding $false;\
         [Console]::InputEncoding=$u;[Console]::OutputEncoding=$u;\
         [Console]::Out.WriteLine('__RS_S1_'+'{nonce}'+'__');[Console]::Out.Flush();\
         $s=New-Object Text.StringBuilder;\
         while($null -ne ($l=[Console]::In.ReadLine())){{\
           $l=$l.Trim();\
           if($l -eq '__RS_S1_END__'){{break}};\
           if($l.Length -gt 0){{[void]$s.Append($l)}}\
         }};\
         &([ScriptBlock]::Create($u.GetString([Convert]::FromBase64String($s.ToString()))))"
    );
    format!(
        "powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {}",
        encode_powershell(&stage1)
    )
}

pub fn windows_worker_loop_script(nonce: &str) -> String {
    format!(
        "$ErrorActionPreference = 'Continue'\r\n\
         $ProgressPreference = 'SilentlyContinue'\r\n\
         Remove-Module PSReadLine -ErrorAction SilentlyContinue\r\n\
         function prompt {{ '' }}\r\n\
         $u = New-Object System.Text.UTF8Encoding $false\r\n\
         $ubom = New-Object System.Text.UTF8Encoding $true\r\n\
         [Console]::InputEncoding = $u\r\n\
         [Console]::OutputEncoding = $u\r\n\
         $OutputEncoding = $u\r\n\
         function Read-SharedBytes($fp) {{\r\n\
           if (-not [System.IO.File]::Exists($fp)) {{ return ,(New-Object byte[] 0) }}\r\n\
           $fs = [System.IO.File]::Open($fp, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)\r\n\
           try {{\r\n\
             $ms = New-Object System.IO.MemoryStream\r\n\
             $fs.CopyTo($ms)\r\n\
             return ,($ms.ToArray())\r\n\
           }} finally {{\r\n\
             $fs.Dispose()\r\n\
           }}\r\n\
         }}\r\n\
         $runner = @'\r\n\
$ErrorActionPreference = 'Continue'\r\n\
$ProgressPreference = 'SilentlyContinue'\r\n\
$u = New-Object System.Text.UTF8Encoding $false\r\n\
[Console]::OutputEncoding = $u\r\n\
[Console]::InputEncoding = $u\r\n\
$OutputEncoding = $u\r\n\
$global:LASTEXITCODE = $null\r\n\
$Error.Clear()\r\n\
$code = 1\r\n\
try {{\r\n\
    & $args[0]\r\n\
    $ok = $?\r\n\
    $ec = $LASTEXITCODE\r\n\
    $he = $Error.Count -gt 0\r\n\
    if ($null -ne $ec) {{ $code = [int]$ec }}\r\n\
    elseif ($ok -and -not $he) {{ $code = 0 }}\r\n\
    else {{ $code = 1 }}\r\n\
}} catch {{\r\n\
    [Console]::Error.WriteLine($_.ToString())\r\n\
    $code = 1\r\n\
}}\r\n\
[System.IO.File]::WriteAllText($args[1], \"$code\")\r\n\
exit $code\r\n\
'@\r\n\
         $tp = [System.IO.Path]::GetTempPath()\r\n\
         $ws = Join-Path $tp 'rs-w-{nonce}.ps1'\r\n\
         $wi = Join-Path $tp 'rs-i-{nonce}.tmp'\r\n\
         [System.IO.File]::WriteAllBytes($wi, (New-Object byte[] 0))\r\n\
         [System.IO.File]::WriteAllText($ws, $runner, $u)\r\n\
         [Console]::Out.WriteLine('__RS_RDY_' + '{nonce}' + '__')\r\n\
         [Console]::Out.Flush()\r\n\
         $sb = New-Object System.Text.StringBuilder\r\n\
         $id = ''\r\n\
         try {{\r\n\
           while ($null -ne ($l = [Console]::In.ReadLine())) {{\r\n\
             $l = $l.Trim()\r\n\
             if ($l.StartsWith('__RS_BEGIN__ ')) {{ $id = $l.Substring(13); [void]$sb.Clear(); continue }}\r\n\
             if ($l.StartsWith('__RS_EXEC__ ')) {{\r\n\
               $p = Join-Path $tp \"rs-$id\"\r\n\
               $r = \"$p.cmd.ps1\"; $o = \"$p.out\"; $e = \"$p.err\"; $ecF = \"$p.ec\"\r\n\
               try {{\r\n\
                 $cmdText = $u.GetString([Convert]::FromBase64String($sb.ToString()))\r\n\
                 [System.IO.File]::WriteAllText($r, $cmdText, $ubom)\r\n\
                 $argStr = \"-NoLogo -NoProfile -NonInteractive -InputFormat None -ExecutionPolicy Bypass -OutputFormat Text -File `\"$ws`\" `\"$r`\" `\"$ecF`\"\"\r\n\
                 $pr = Start-Process -FilePath 'powershell.exe' -ArgumentList $argStr -RedirectStandardInput $wi -RedirectStandardOutput $o -RedirectStandardError $e -PassThru -NoNewWindow\r\n\
                 $pr.WaitForExit()\r\n\
                 $c = if ([System.IO.File]::Exists($ecF)) {{ [int]([System.IO.File]::ReadAllText($ecF).Trim()) }} elseif ($null -ne $pr.ExitCode) {{ [int]$pr.ExitCode }} else {{ 1 }}\r\n\
                 $outB = Read-SharedBytes $o\r\n\
                 $errB = Read-SharedBytes $e\r\n\
                 $ob = [Convert]::ToBase64String($outB)\r\n\
                 $et = $u.GetString($errB)\r\n\
                 if ($et.StartsWith('#< CLIXML')) {{\r\n\
                   try {{\r\n\
                     $x = [xml]($et -replace '^#< CLIXML\\r?\\n', '')\r\n\
                     $pts = @($x.Objs.ChildNodes | Where-Object {{ $_.Name -eq 'S' -and $_.GetAttribute('S') -eq 'Error' }} | ForEach-Object {{ $_.InnerText }})\r\n\
                     if ($pts.Count -gt 0) {{\r\n\
                       $et = ($pts -join '') -replace '_x000D__x000A_', \"`r`n\" -replace '_x000A_', \"`n\" -replace '_x000D_', \"`r\" -replace '_x005F_', '_'\r\n\
                     }}\r\n\
                   }} catch {{}}\r\n\
                 }}\r\n\
                 $eb = [Convert]::ToBase64String($u.GetBytes($et))\r\n\
                 [Console]::Out.WriteLine(\"`n__RS_RES_${{id}}__:${{c}}:${{ob}}:${{eb}}:END\")\r\n\
                 [Console]::Out.Flush()\r\n\
               }} catch {{\r\n\
                 $eb = [Convert]::ToBase64String($u.GetBytes($_.ToString()))\r\n\
                 [Console]::Out.WriteLine(\"`n__RS_RES_${{id}}__:1::${{eb}}:END\")\r\n\
                 [Console]::Out.Flush()\r\n\
               }} finally {{\r\n\
                 Remove-Item -Force -ErrorAction SilentlyContinue $r, $o, $e, $ecF\r\n\
                 $id = ''; [void]$sb.Clear()\r\n\
               }}\r\n\
             }} elseif ($id -ne '' -and $l.Length -gt 0) {{\r\n\
               [void]$sb.Append($l)\r\n\
             }}\r\n\
           }}\r\n\
         }} finally {{\r\n\
           Remove-Item -Force -ErrorAction SilentlyContinue $ws, $wi\r\n\
         }}"
    )
}

pub fn encode_powershell(script: &str) -> String {
    let bytes: Vec<u8> = script
        .encode_utf16()
        .flat_map(|value| value.to_le_bytes())
        .collect();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

// ── In-Process Per-Device Terminal Session Pool ────────────────────────

struct TerminalActorRequest {
    command: String,
    timeout: Duration,
    session_reused: bool,
    cancel: CancellationToken,
    reply: oneshot::Sender<ExecOutcome>,
}

struct StartCooldown {
    retry_after: Instant,
    error: String,
}

type TerminalSlot = Arc<Mutex<Option<mpsc::Sender<TerminalActorRequest>>>>;

#[derive(Clone)]
pub struct TerminalSessionPool {
    config: McpConfigProvider,
    slots: Arc<Mutex<HashMap<String, TerminalSlot>>>,
    cooldowns: Arc<Mutex<HashMap<String, StartCooldown>>>,
}

impl TerminalSessionPool {
    pub fn new(config: McpConfigProvider) -> Self {
        Self {
            config,
            slots: Arc::new(Mutex::new(HashMap::new())),
            cooldowns: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    async fn device_slot(&self, device_id: &str) -> TerminalSlot {
        let mut slots = self.slots.lock().await;
        slots
            .entry(device_id.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(None)))
            .clone()
    }

    pub async fn run_command(
        &self,
        device_id: &str,
        command: String,
        timeout_seconds: u64,
        cancel: CancellationToken,
    ) -> Result<ExecOutcome, String> {
        let timeout = Duration::from_secs(timeout_seconds);
        validate_exec_request(&command, timeout).map_err(|e| e.to_string())?;

        // Serialize same-device terminal operations safely while remaining 100% cancel-safe.
        let slot = self.device_slot(device_id).await;
        let mut guard = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err("command cancelled before acquiring terminal session".to_owned()),
            g = slot.lock() => g,
        };

        let mut session_reused = false;
        if let Some(existing) = guard.as_ref() {
            if !existing.is_closed() {
                session_reused = true;
            } else {
                *guard = None;
            }
        }

        if guard.is_none() {
            self.check_cooldown(device_id).await?;
            let cfg = match self.config.resolve_device_config(device_id).await {
                Ok(cfg) => cfg,
                Err(err) => {
                    let msg = format!("{err:#}");
                    self.record_failure(device_id, &msg).await;
                    return Err(msg);
                }
            };
            match spawn_terminal_actor(device_id.to_owned(), cfg).await {
                Ok(tx) => {
                    self.clear_cooldown(device_id).await;
                    *guard = Some(tx);
                }
                Err(err) => {
                    let msg = format!("{err:#}");
                    self.record_failure(device_id, &msg).await;
                    return Err(msg);
                }
            }
        }

        let tx = guard.as_ref().expect("actor initialized").clone();
        let (reply_tx, reply_rx) = oneshot::channel();
        let req = TerminalActorRequest {
            command,
            timeout,
            session_reused,
            cancel: cancel.clone(),
            reply: reply_tx,
        };

        if tx.send(req).await.is_err() {
            *guard = None;
            return Err("terminal session closed before accepting command".to_owned());
        }

        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                // Cancel token notifies actor directly so it immediately closes active terminal_id!
                Err("terminal command cancelled by MCP client".to_owned())
            }
            res = reply_rx => {
                match res {
                    Ok(outcome) => {
                        if outcome.reconnect_on_next_call {
                            *guard = None;
                        }
                        Ok(outcome)
                    }
                    Err(_) => {
                        *guard = None;
                        Err("terminal session terminated unexpectedly during execution".to_owned())
                    }
                }
            }
        }
    }

    async fn check_cooldown(&self, device_id: &str) -> Result<(), String> {
        let mut cooldowns = self.cooldowns.lock().await;
        if let Some(entry) = cooldowns.get(device_id) {
            let now = Instant::now();
            if entry.retry_after > now {
                let rem = entry.retry_after.saturating_duration_since(now).as_secs_f64();
                return Err(format!(
                    "terminal session startup retry suppressed for {rem:.1}s after previous failure: {}",
                    entry.error
                ));
            }
            cooldowns.remove(device_id);
        }
        Ok(())
    }

    async fn record_failure(&self, device_id: &str, error: &str) {
        self.config.invalidate_cache().await;
        self.cooldowns.lock().await.insert(
            device_id.to_owned(),
            StartCooldown {
                retry_after: Instant::now() + SESSION_START_FAILURE_COOLDOWN,
                error: error.to_owned(),
            },
        );
    }

    async fn clear_cooldown(&self, device_id: &str) {
        self.cooldowns.lock().await.remove(device_id);
    }
}

async fn spawn_terminal_actor(
    device_id: String,
    cfg: ConnectionConfig,
) -> Result<mpsc::Sender<TerminalActorRequest>> {
    let service_id = format!("ts_{}", uuid::Uuid::new_v4());
    let mut session =
        connect_and_authenticate(&device_id, &cfg, ServiceTarget::Terminal { service_id }).await?;
    let mut parser = FrameStreamParser::new();
    let initial_tid = 0;
    open_and_bootstrap_worker(
        &mut session.stream,
        &session.peer.platform,
        initial_tid,
        &mut parser,
    )
    .await?;

    let (tx, mut rx) = mpsc::channel::<TerminalActorRequest>(8);
    tokio::spawn(async move {
        let mut active_tid: Option<i32> = Some(initial_tid);
        let mut next_tid: i32 = 1;
        let mut last_activity = time::Instant::now();
        let mut keepalive = time::interval_at(
            time::Instant::now() + Duration::from_secs(15),
            Duration::from_secs(15),
        );

        loop {
            tokio::select! {
                maybe_req = rx.recv() => {
                    let Some(req) = maybe_req else {
                        if let Some(tid) = active_tid {
                            close_terminal(&mut session.stream, tid).await.ok();
                        }
                        break;
                    };

                    if req.cancel.is_cancelled() {
                        continue;
                    }

                    let mut terminal_reused = true;
                    if active_tid.is_none() {
                        terminal_reused = false;
                        let tid = next_tid;
                        next_tid = next_tid.wrapping_add(1).max(1);
                        if let Err(err) = open_and_bootstrap_worker(
                            &mut session.stream,
                            &session.peer.platform,
                            tid,
                            &mut parser,
                        )
                        .await
                        {
                            let _ = req.reply.send(ExecOutcome {
                                ok: false,
                                operation: "exec",
                                device_id: session.device_id.clone(),
                                hostname: session.peer.hostname.clone(),
                                platform: session.peer.platform.clone(),
                                exit_code: -1,
                                stdout: String::new(),
                                stderr: format!("{err:#}"),
                                duration_ms: 0,
                                stage: "session_disconnected",
                                timed_out: Some(false),
                                output_complete: Some(false),
                                replayed: false,
                                session_channel: "terminal",
                                session_reused: req.session_reused,
                                terminal_reused: false,
                                via_relay: session.via_relay,
                                reconnect_on_next_call: true,
                                connection_policy: "reuse_until_disconnect_or_300s_idle",
                            });
                            break;
                        }
                        active_tid = Some(tid);
                    }

                    let tid = active_tid.expect("terminal opened");
                    let is_win = is_windows_platform(&session.peer.platform);
                    let exec_res = run_command_in_worker(
                        &mut session.stream,
                        is_win,
                        tid,
                        &mut parser,
                        &req.command,
                        req.timeout,
                        &req.cancel,
                    )
                    .await;
                    last_activity = time::Instant::now();

                    match exec_res {
                        Ok(captured) => {
                            let _ = req.reply.send(ExecOutcome {
                                ok: captured.exit_code == 0,
                                operation: "exec",
                                device_id: session.device_id.clone(),
                                hostname: session.peer.hostname.clone(),
                                platform: session.peer.platform.clone(),
                                exit_code: captured.exit_code,
                                stdout: captured.stdout,
                                stderr: captured.stderr,
                                duration_ms: captured.duration_ms,
                                stage: "command_completed",
                                timed_out: None,
                                output_complete: None,
                                replayed: false,
                                session_channel: "terminal",
                                session_reused: req.session_reused,
                                terminal_reused: req.session_reused && terminal_reused,
                                via_relay: session.via_relay,
                                reconnect_on_next_call: false,
                                connection_policy: "reuse_until_disconnect_or_300s_idle",
                            });
                        }
                        Err(ExecFailure::Cancelled) => {
                            // Isolate cancelled command by closing only this terminal_id; keep encrypted connection!
                            close_terminal(&mut session.stream, tid).await.ok();
                            active_tid = None;
                            parser.clear();
                        }
                        Err(ExecFailure::TimedOut { duration_ms, timeout_seconds }) => {
                            // Close stuck terminal_id on the same connection so next call opens tid+1 in 1 RTT!
                            let stream_ok = close_terminal(&mut session.stream, tid).await.is_ok();
                            active_tid = None;
                            parser.clear();
                            let _ = req.reply.send(ExecOutcome {
                                ok: false,
                                operation: "exec",
                                device_id: session.device_id.clone(),
                                hostname: session.peer.hostname.clone(),
                                platform: session.peer.platform.clone(),
                                exit_code: -1,
                                stdout: String::new(),
                                stderr: format!("[exec_wait_result] timeout after {timeout_seconds} seconds"),
                                duration_ms,
                                stage: "command_timeout",
                                timed_out: Some(true),
                                output_complete: Some(false),
                                replayed: false,
                                session_channel: "terminal",
                                session_reused: req.session_reused,
                                terminal_reused: req.session_reused && terminal_reused,
                                via_relay: session.via_relay,
                                reconnect_on_next_call: !stream_ok,
                                connection_policy: "reuse_until_disconnect_or_300s_idle",
                            });
                            if !stream_ok {
                                break;
                            }
                        }
                        Err(ExecFailure::OutputOverflow { limit_bytes, duration_ms }) => {
                            let stream_ok = close_terminal(&mut session.stream, tid).await.is_ok();
                            active_tid = None;
                            parser.clear();
                            let _ = req.reply.send(ExecOutcome {
                                ok: false,
                                operation: "exec",
                                device_id: session.device_id.clone(),
                                hostname: session.peer.hostname.clone(),
                                platform: session.peer.platform.clone(),
                                exit_code: -1,
                                stdout: String::new(),
                                stderr: format!("[exec_capture] terminal output exceeded {limit_bytes} bytes"),
                                duration_ms,
                                stage: "output_limit_exceeded",
                                timed_out: Some(false),
                                output_complete: Some(false),
                                replayed: false,
                                session_channel: "terminal",
                                session_reused: req.session_reused,
                                terminal_reused: req.session_reused && terminal_reused,
                                via_relay: session.via_relay,
                                reconnect_on_next_call: !stream_ok,
                                connection_policy: "reuse_until_disconnect_or_300s_idle",
                            });
                            if !stream_ok {
                                break;
                            }
                        }
                        Err(ExecFailure::Disconnected { error, duration_ms }) => {
                            close_terminal(&mut session.stream, tid).await.ok();
                            let _ = req.reply.send(ExecOutcome {
                                ok: false,
                                operation: "exec",
                                device_id: session.device_id.clone(),
                                hostname: session.peer.hostname.clone(),
                                platform: session.peer.platform.clone(),
                                exit_code: -1,
                                stdout: String::new(),
                                stderr: format!("{error:#}"),
                                duration_ms,
                                stage: "session_disconnected",
                                timed_out: Some(false),
                                output_complete: Some(false),
                                replayed: false,
                                session_channel: "terminal",
                                session_reused: req.session_reused,
                                terminal_reused: req.session_reused && terminal_reused,
                                via_relay: session.via_relay,
                                reconnect_on_next_call: true,
                                connection_policy: "reuse_until_disconnect_or_300s_idle",
                            });
                            break;
                        }
                    }
                }
                incoming = session.stream.next() => {
                    let Some(Ok(bytes)) = incoming else {
                        log::debug!("Idle terminal stream closed for {}", session.device_id);
                        break;
                    };
                    let Ok(message) = Message::parse_from_bytes(&bytes) else {
                        break;
                    };
                    match message.union {
                        Some(message::Union::TerminalResponse(resp)) => {
                            use terminal_response::Union;
                            match resp.union {
                                Some(Union::Closed(closed)) if Some(closed.terminal_id) == active_tid => {
                                    active_tid = None;
                                    parser.clear();
                                }
                                Some(Union::Error(err)) if Some(err.terminal_id) == active_tid => {
                                    active_tid = None;
                                    parser.clear();
                                }
                                _ => {}
                            }
                        }
                        Some(message::Union::TestDelay(delay)) => {
                            if respond_to_test_delay(&mut session.stream, delay).await.is_err() {
                                break;
                            }
                        }
                        Some(message::Union::MessageBox(msg)) if msg.msgtype == "error" => {
                            break;
                        }
                        _ => {}
                    }
                }
                _ = keepalive.tick() => {
                    if session.stream.send(&Message::new()).await.is_err() {
                        break;
                    }
                }
                _ = time::sleep_until(last_activity + SESSION_IDLE_TIMEOUT) => {
                    if let Some(tid) = active_tid {
                        close_terminal(&mut session.stream, tid).await.ok();
                    }
                    break;
                }
            }
        }
    });

    Ok(tx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_parser_tolerates_conpty_controls_and_line_wraps_inside_end_marker() {
        let mut parser = FrameStreamParser::new();
        let req_id = "abc123def";
        // Split escape sequence across two chunks AND wrap right inside `:END` (`:EN\r\n\x1b[?25lD`)
        let chunk1 = format!("noise __RS_RES_{req_id}__:7:aGVs\u{8}\u{1b}[");
        let chunk2 = "?25h\u{1b}[?25l bG8=:Ym\r\nFk:EN\r\n\u{1b}[?25lD\r\n";

        parser.push_bytes(chunk1.as_bytes(), 1024).unwrap();
        assert!(parser.try_take_response(req_id).unwrap().is_none());

        parser.push_bytes(chunk2.as_bytes(), 1024).unwrap();
        let parsed = parser.try_take_response(req_id).unwrap().expect("frame");
        assert_eq!(parsed.0, 7);
        assert_eq!(parsed.1, "hello");
        assert_eq!(parsed.2, "bad");
    }

    #[test]
    fn frame_parser_enforces_capture_limit() {
        let mut parser = FrameStreamParser::new();
        assert!(parser.push_bytes(b"12345", 5).is_ok());
        assert_eq!(parser.push_bytes(b"6", 5), Err(5));
    }

    #[test]
    fn posix_bootstrap_fits_well_under_macos_max_canon() {
        let cmd = posix_worker_bootstrap_command("0123456789abcdef0123456789abcdef");
        assert!(
            cmd.len() < 950,
            "POSIX single-line bootstrap length {} must stay far below macOS MAX_CANON (1024)",
            cmd.len()
        );
    }

    #[test]
    fn command_validation_allows_up_to_64k() {
        let big = "x".repeat(60 * 1024);
        assert!(validate_exec_request(&big, Duration::from_secs(60)).is_ok());
        let too_big = "x".repeat(MAX_COMMAND_BYTES + 1);
        assert!(validate_exec_request(&too_big, Duration::from_secs(60)).is_err());
    }

    #[test]
    fn windows_bootstrap_fits_under_cmd_line_limit_and_preserves_exit_status_logic() {
        let cmd = windows_worker_bootstrap_command("0123456789abcdef0123456789abcdef");
        assert!(
            cmd.len() < 1600,
            "Windows Stage-1 bootstrap length {} must stay well below ConPTY 4096 input queue",
            cmd.len()
        );
        let loop_script = windows_worker_loop_script("nonce");
        assert!(loop_script.contains("$Error.Clear()"));
        assert!(loop_script.contains("if ($ok -and -not $he)"));
    }

    #[test]
    fn bootstrap_never_contains_literal_ready_token_that_echo_could_false_match() {
        let nonce = "0123456789abcdef0123456789abcdef";
        let ready = format!("__RS_RDY_{nonce}__");
        assert!(!posix_worker_bootstrap_command(nonce).contains(&ready));
        assert!(!windows_worker_bootstrap_command(nonce).contains(&ready));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn posix_worker_executes_real_multiline_commands_in_bin_sh() {
        use std::process::Stdio;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let nonce = "e2e_nonce_1234";
        let bootstrap = posix_worker_bootstrap_command(nonce);
        let mut child = tokio::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(&bootstrap)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();

        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let mut parser = FrameStreamParser::new();
        let mut buf = [0_u8; 4096];

        // Wait for ready marker
        let ready_token = format!("__RS_RDY_{nonce}__");
        loop {
            let n = stdout.read(&mut buf).await.unwrap();
            assert!(n > 0);
            parser.push_bytes(&buf[..n], MAX_EXEC_CAPTURE_BYTES).unwrap();
            if parser.take_ready_marker(&ready_token) {
                break;
            }
        }

        // Send a 5 KB script with single quotes, UTF-8 CJK, stderr, and custom exit code 17
        let padding = "# ".to_owned() + &"x".repeat(5000) + "\n";
        let script = format!("{padding}printf '你好:%s' \"it's ok\"; printf 'warn!' >&2; exit 17");
        let b64 = base64::engine::general_purpose::STANDARD.encode(script.as_bytes());
        let req_id = "req_001";
        stdin
            .write_all(format!("__RS_BEGIN__ {req_id}\r\n").as_bytes())
            .await
            .unwrap();
        for chunk in b64.as_bytes().chunks(STDIN_LINE_CHUNK_CHARS) {
            stdin.write_all(chunk).await.unwrap();
            stdin.write_all(b"\r\n").await.unwrap();
        }
        stdin
            .write_all(format!("__RS_EXEC__ {req_id}\r\n").as_bytes())
            .await
            .unwrap();
        stdin.flush().await.unwrap();

        let (code, out, err) = loop {
            let n = stdout.read(&mut buf).await.unwrap();
            assert!(n > 0);
            parser.push_bytes(&buf[..n], MAX_EXEC_CAPTURE_BYTES).unwrap();
            if let Some(res) = parser.try_take_response(req_id).unwrap() {
                break res;
            }
        };

        assert_eq!(code, 17);
        assert_eq!(out, "你好:it's ok");
        assert_eq!(err, "warn!");
    }
}
