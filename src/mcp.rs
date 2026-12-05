use crate::{
    config::{validate_device_id, McpConfigProvider},
    terminal::{TerminalSessionPool, MAX_COMMAND_BYTES, MAX_EXEC_TIMEOUT_SECONDS},
    transfer::{
        file_fingerprint_async, FileSessionPool, FileSnapshot, ProgressCallback, TransferJobSpec,
    },
    tunnel::{
        TunnelManager, DEFAULT_TUNNEL_IDLE_TIMEOUT_SECONDS, MAX_TUNNEL_IDLE_TIMEOUT_SECONDS,
    },
};
use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ProgressNotificationParam, ProgressToken, RequestMetaObject},
    schemars, tool, tool_handler, tool_router, Peer, RoleServer, ServerHandler, ServiceExt,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio_util::sync::CancellationToken;

const MAX_ERROR_BYTES: usize = 16 * 1024;

#[derive(Clone)]
pub struct RustDeskMcp {
    config: McpConfigProvider,
    terminals: TerminalSessionPool,
    files: FileSessionPool,
    tunnels: TunnelManager,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ListPathParams {
    /// Exact RustDesk device ID returned by rustdesk_list_devices.
    pub device_id: String,
    /// Exact directory or file path on the remote device (use "/" on Windows to list logical drives).
    pub remote_path: String,
    /// Include hidden files/directories when listing a directory. Defaults to false.
    #[serde(default)]
    pub include_hidden: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct RunCommandParams {
    /// Exact RustDesk device ID returned by rustdesk_list_devices.
    pub device_id: String,
    /// One command or script (up to 64 KiB) interpreted by PowerShell on Windows or /bin/sh on macOS/Linux.
    pub command: String,
    /// Hard command timeout in seconds, from 1 through 300. Defaults to 60.
    #[schemars(range(min = 1, max = 300))]
    pub timeout_seconds: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct UploadFileParams {
    /// Exact RustDesk device ID returned by rustdesk_list_devices.
    pub device_id: String,
    /// Existing regular file on the MCP host.
    pub local_path: String,
    /// Exact destination file path on the remote device.
    pub remote_path: String,
    /// Whether to overwrite an existing remote file. Defaults to true.
    #[serde(default)]
    pub overwrite: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct DownloadFileParams {
    /// Exact RustDesk device ID returned by rustdesk_list_devices.
    pub device_id: String,
    /// Exact existing regular-file path on the remote device.
    pub remote_path: String,
    /// Exact destination file path on the MCP host.
    pub local_path: String,
    /// Whether to overwrite an existing local file. Defaults to true.
    #[serde(default)]
    pub overwrite: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct OpenTunnelParams {
    /// Exact RustDesk device ID returned by rustdesk_list_devices.
    pub device_id: String,
    /// Target TCP port on the remote network (1..=65535).
    #[schemars(range(min = 1, max = 65535))]
    pub remote_port: u16,
    /// Target host reachable from the remote device. Defaults to "127.0.0.1".
    #[serde(default)]
    pub remote_host: Option<String>,
    /// Local TCP port to bind on the MCP host. Omit or pass 0 to auto-allocate a free port.
    #[serde(default)]
    pub local_port: Option<u16>,
    /// Local bind IP/interface on the MCP host. Defaults to "127.0.0.1".
    #[serde(default)]
    pub bind_host: Option<String>,
    /// Auto-close the tunnel after this many idle seconds with zero active connections (10..=86400). Defaults to 1800.
    #[schemars(range(min = 10, max = 86400))]
    #[serde(default)]
    pub idle_timeout_seconds: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ListTunnelsParams {
    /// Optional device_id filter; omit to list all active tunnels.
    #[serde(default)]
    pub device_id: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct CloseTunnelParams {
    /// Exact tunnel_id returned by rustdesk_open_tunnel or rustdesk_list_tunnels.
    #[serde(default)]
    pub tunnel_id: Option<String>,
    /// Optional device_id filter when `all` is true.
    #[serde(default)]
    pub device_id: Option<String>,
    /// Set true to close all active tunnels (or all tunnels for `device_id`).
    #[serde(default)]
    pub all: Option<bool>,
}

impl RustDeskMcp {
    pub fn new(config: McpConfigProvider) -> Self {
        Self {
            terminals: TerminalSessionPool::new(config.clone()),
            files: FileSessionPool::new(config.clone()),
            tunnels: TunnelManager::new(config.clone()),
            config,
        }
    }
}

#[tool_router]
impl RustDeskMcp {
    #[tool(
        name = "rustdesk_list_devices",
        description = "Read the live RustDesk peer TOML files natively and return the current saved-device list (including id, hostname, alias, platform, username) without opening a remote connection. Call once when resolving a target for a task; refresh only when the target changes, the user asks, matching is ambiguous, or device/session validation fails.",
        annotations(
            title = "List Saved RustDesk Devices",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn list_devices(&self) -> CallToolResult {
        let devices = match self.config.list_devices().await {
            Ok(devices) => devices,
            Err(error) => return tool_error("devices", format!("{error:#}")),
        };
        CallToolResult::structured(json!({
            "ok": true,
            "fresh": true,
            "queried_at_unix_ms": unix_time_millis(),
            "devices": devices
        }))
    }

    #[tool(
        name = "rustdesk_list_path",
        description = "Inspect a remote directory or single file through the reusable RustDesk file-transfer channel without opening a terminal. Returns `exists`, `kind` (`dir`, `file`, `drive`, `missing`, etc.), file size/mtime metadata, or directory entries. On Windows remotes, pass `/` to list logical drives.",
        annotations(
            title = "Inspect Remote Directory or File",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn list_path(
        &self,
        Parameters(params): Parameters<ListPathParams>,
        cancel: CancellationToken,
    ) -> CallToolResult {
        if let Err(error) = validate_device_id(&params.device_id) {
            return tool_error("validate_device", error);
        }
        if params.remote_path.trim().is_empty() {
            return tool_error("validate_remote_path", "remote_path cannot be empty");
        }
        match self
            .files
            .list_path(
                &params.device_id,
                params.remote_path,
                params.include_hidden.unwrap_or(false),
                cancel,
            )
            .await
        {
            Ok(outcome) => match serde_json::to_value(outcome) {
                Ok(val) => CallToolResult::structured(val),
                Err(err) => tool_error("serialize_result", err.to_string()),
            },
            Err(error) => session_error("file_session", error),
        }
    }

    #[tool(
        name = "rustdesk_run_command",
        description = "Run one bounded command or script (up to 64 KiB) through the per-device reusable terminal worker and return its real exit code, stdout, stderr, authenticated device identity, platform, duration, and connection reuse details. Timed-out or cancelled commands isolate and close only the active terminal_id while keeping the authenticated connection reusable, and never replay an interrupted command.",
        annotations(
            title = "Run Remote Command",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn run_command(
        &self,
        Parameters(params): Parameters<RunCommandParams>,
        cancel: CancellationToken,
    ) -> CallToolResult {
        if let Err(error) = validate_device_id(&params.device_id) {
            return tool_error("validate_device", error);
        }
        if params.command.trim().is_empty() {
            return tool_error("validate_command", "command cannot be empty");
        }
        if params.command.len() > MAX_COMMAND_BYTES {
            return tool_error(
                "validate_command",
                format!("command exceeds {MAX_COMMAND_BYTES} bytes"),
            );
        }
        let timeout_seconds = params.timeout_seconds.unwrap_or(60);
        if !(1..=MAX_EXEC_TIMEOUT_SECONDS).contains(&timeout_seconds) {
            return tool_error(
                "validate_timeout",
                format!("timeout_seconds must be between 1 and {MAX_EXEC_TIMEOUT_SECONDS}"),
            );
        }

        let outcome = match self
            .terminals
            .run_command(&params.device_id, params.command, timeout_seconds, cancel)
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => return session_error("terminal_session", error),
        };

        let value = match serde_json::to_value(&outcome) {
            Ok(val) => val,
            Err(err) => return tool_error("serialize_result", err.to_string()),
        };
        if outcome.ok {
            CallToolResult::structured(value)
        } else {
            CallToolResult::structured_error(value)
        }
    }

    #[tool(
        name = "rustdesk_upload_file",
        description = "Upload one local regular file, including >4 GiB files, through the per-device reusable file-transfer session and return byte count, local SHA-256, resume offset, and connection reuse details. Emits live MCP progress notifications when a progressToken is supplied, reconnects up to 32 times on confirmed mid-transfer disconnects with data progress, and automatically completes >4 GiB tails via verified chunks if RustDesk's 32-bit resume offset stalls. Set `overwrite: false` to prevent overwriting an existing remote target.",
        annotations(
            title = "Upload File to Remote Device",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn upload_file(
        &self,
        Parameters(params): Parameters<UploadFileParams>,
        peer: Peer<RoleServer>,
        meta: RequestMetaObject,
        cancel: CancellationToken,
    ) -> CallToolResult {
        if let Err(error) = validate_device_id(&params.device_id) {
            return tool_error("validate_device", error);
        }
        if params.remote_path.is_empty() {
            return tool_error("validate_remote_path", "remote_path cannot be empty");
        }
        let local_path = PathBuf::from(&params.local_path);
        let snapshot_before = match FileSnapshot::capture(&local_path) {
            Ok(snap) => snap,
            Err(error) => return tool_error("validate_local_file", error),
        };

        let progress_cb = make_progress_callback(peer, meta.get_progress_token(), "uploading");
        let mut value = match self
            .files
            .transfer_with_resume(
                &params.device_id,
                TransferJobSpec {
                    is_upload: true,
                    local_path: local_path.clone(),
                    remote_path: params.remote_path.clone(),
                    overwrite: params.overwrite.unwrap_or(true),
                    cancel,
                    progress_cb,
                },
                Some(&self.terminals),
            )
            .await
        {
            Ok(val) => val,
            Err(error) => return session_error("file_session", error),
        };

        if value.get("ok").and_then(Value::as_bool) != Some(true) {
            return CallToolResult::structured_error(value);
        }

        let (snapshot_after, sha256) = match file_fingerprint_async(local_path.clone()).await {
            Ok(res) => res,
            Err(error) => return tool_error("verify_local_file", error),
        };
        if snapshot_after != snapshot_before {
            return tool_error(
                "local_changed_during_transfer",
                format!(
                    "local file changed while uploading: {}",
                    local_path.display()
                ),
            );
        }

        if let Some(object) = value.as_object_mut() {
            object.insert("bytes".to_owned(), Value::from(snapshot_after.size));
            object.insert("sha256".to_owned(), Value::String(sha256));
            object.insert("stage".to_owned(), Value::String("remote_done".to_owned()));
        }
        CallToolResult::structured(value)
    }

    #[tool(
        name = "rustdesk_download_file",
        description = "Download one remote regular file, including >4 GiB files, through the per-device reusable file-transfer session and return byte count, verified local SHA-256, resume offset, and connection reuse details. Emits live MCP progress notifications when a progressToken is supplied, reconnects up to 32 times on confirmed mid-transfer disconnects, and automatically completes >4 GiB tails via verified chunks if RustDesk's 32-bit resume offset stalls. Set `overwrite: false` to prevent overwriting an existing local file.",
        annotations(
            title = "Download File from Remote Device",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn download_file(
        &self,
        Parameters(params): Parameters<DownloadFileParams>,
        peer: Peer<RoleServer>,
        meta: RequestMetaObject,
        cancel: CancellationToken,
    ) -> CallToolResult {
        if let Err(error) = validate_device_id(&params.device_id) {
            return tool_error("validate_device", error);
        }
        if params.remote_path.is_empty() {
            return tool_error("validate_remote_path", "remote_path cannot be empty");
        }
        if params.local_path.is_empty() {
            return tool_error("validate_local_path", "local_path cannot be empty");
        }

        let local_path = PathBuf::from(&params.local_path);
        let progress_cb = make_progress_callback(peer, meta.get_progress_token(), "downloading");
        let mut value = match self
            .files
            .transfer_with_resume(
                &params.device_id,
                TransferJobSpec {
                    is_upload: false,
                    local_path: local_path.clone(),
                    remote_path: params.remote_path.clone(),
                    overwrite: params.overwrite.unwrap_or(true),
                    cancel,
                    progress_cb,
                },
                Some(&self.terminals),
            )
            .await
        {
            Ok(val) => val,
            Err(error) => return session_error("file_session", error),
        };

        if value.get("ok").and_then(Value::as_bool) != Some(true) {
            return CallToolResult::structured_error(value);
        }

        let (snapshot, sha256) = match file_fingerprint_async(Path::new(&params.local_path).to_path_buf()).await {
            Ok(res) => res,
            Err(error) => return tool_error("verify_local_file", error),
        };
        if let Some(object) = value.as_object_mut() {
            object.insert("bytes".to_owned(), Value::from(snapshot.size));
            object.insert("sha256".to_owned(), Value::String(sha256));
            object.insert(
                "stage".to_owned(),
                Value::String("local_verified".to_owned()),
            );
        }
        CallToolResult::structured(value)
    }

    #[tool(
        name = "rustdesk_open_tunnel",
        description = "Open a local TCP port-forward listener backed by RustDesk's native `PORT_FORWARD` channel (`127.0.0.1:<local_port>` -> `<remote_host>:<remote_port>` on the target device). Performs an immediate preflight authentication check and returns `tunnel_id` and the bound `local_port` (pass `local_port: 0` or omit to allocate a free ephemeral port).",
        annotations(
            title = "Open Local TCP Port Forward Tunnel",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn open_tunnel(&self, Parameters(params): Parameters<OpenTunnelParams>) -> CallToolResult {
        if let Err(error) = validate_device_id(&params.device_id) {
            return tool_error("validate_device", error);
        }
        let bind_host = params
            .bind_host
            .as_deref()
            .unwrap_or("127.0.0.1")
            .trim();
        let remote_host = params
            .remote_host
            .unwrap_or_else(|| "127.0.0.1".to_owned());
        let local_port = params.local_port.unwrap_or(0);
        let idle_timeout_seconds = params
            .idle_timeout_seconds
            .unwrap_or(DEFAULT_TUNNEL_IDLE_TIMEOUT_SECONDS);
        if !(10..=MAX_TUNNEL_IDLE_TIMEOUT_SECONDS).contains(&idle_timeout_seconds) {
            return tool_error(
                "validate_timeout",
                format!(
                    "idle_timeout_seconds must be between 10 and {MAX_TUNNEL_IDLE_TIMEOUT_SECONDS}"
                ),
            );
        }

        match self
            .tunnels
            .open_tunnel(
                &params.device_id,
                bind_host,
                local_port,
                remote_host,
                params.remote_port,
                idle_timeout_seconds,
            )
            .await
        {
            Ok(snapshot) => CallToolResult::structured(json!({
                "ok": true,
                "stage": "tunnel_opened",
                "tunnel": snapshot
            })),
            Err(error) => session_error("port_forward", error),
        }
    }

    #[tool(
        name = "rustdesk_list_tunnels",
        description = "List active local RustDesk TCP port-forward tunnels managed by this MCP server, including bound local port, remote target, active/total connection counts, and transferred byte counters.",
        annotations(
            title = "List Active TCP Port Forward Tunnels",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn list_tunnels(
        &self,
        Parameters(params): Parameters<ListTunnelsParams>,
    ) -> CallToolResult {
        if let Some(dev) = params.device_id.as_deref() {
            if let Err(error) = validate_device_id(dev) {
                return tool_error("validate_device", error);
            }
        }
        let tunnels = self
            .tunnels
            .list_tunnels(params.device_id.as_deref())
            .await;
        CallToolResult::structured(json!({
            "ok": true,
            "count": tunnels.len(),
            "tunnels": tunnels
        }))
    }

    #[tool(
        name = "rustdesk_close_tunnel",
        description = "Close one active RustDesk TCP port-forward tunnel by `tunnel_id`, or set `all: true` (optionally scoped by `device_id`) to close multiple tunnels and release their local ports immediately.",
        annotations(
            title = "Close TCP Port Forward Tunnel",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn close_tunnel(
        &self,
        Parameters(params): Parameters<CloseTunnelParams>,
    ) -> CallToolResult {
        if params.all == Some(true) {
            if let Some(dev) = params.device_id.as_deref() {
                if let Err(error) = validate_device_id(dev) {
                    return tool_error("validate_device", error);
                }
            }
            let closed = self
                .tunnels
                .close_matching(params.device_id.as_deref())
                .await;
            return CallToolResult::structured(json!({
                "ok": true,
                "stage": "tunnels_closed",
                "closed_count": closed.len(),
                "closed": closed
            }));
        }

        let Some(tunnel_id) = params.tunnel_id.as_deref().filter(|s| !s.trim().is_empty()) else {
            return tool_error(
                "validate_tunnel",
                "provide `tunnel_id` or set `all: true`",
            );
        };
        match self.tunnels.close_tunnel(tunnel_id).await {
            Some(snapshot) => CallToolResult::structured(json!({
                "ok": true,
                "stage": "tunnel_closed",
                "closed_count": 1,
                "closed": snapshot
            })),
            None => CallToolResult::structured(json!({
                "ok": true,
                "stage": "already_closed",
                "closed_count": 0,
                "tunnel_id": tunnel_id
            })),
        }
    }
}

#[tool_handler(
    name = "rustdesk",
    version = "0.6.4",
    instructions = "Call rustdesk_list_devices once when a task first resolves a RustDesk target, then reuse that exact device_id and its in-process authenticated sessions for subsequent operations on the same target without relisting. Refresh only when the target changes, the user requests it, matching is ambiguous, a new unrelated task starts, or device/session validation fails. Device listing reads live local peer TOML files natively and does not connect. Use rustdesk_list_path to inspect remote directories or file metadata over the file channel without opening a terminal. Commands reuse one resident terminal worker per device; uploads, downloads, and path queries reuse a separate file-transfer session; TCP tunnels use rustdesk_open_tunnel/list_tunnels/close_tunnel and should be closed when finished. Idle terminal/file sessions retire after 300 seconds; repeated startup failures cool down for 10 seconds. Timed-out or cancelled commands close only the active terminal_id while preserving the underlying session and are never replayed. File transfers emit live MCP progress notifications, reconnect up to 32 times after confirmed disconnects with data progress, and automatically complete >4 GiB tails via verified chunks if the 32-bit resume offset stalls. Never replay an interrupted terminal command, request or log credentials, or silently switch to SSH."
)]
impl ServerHandler for RustDeskMcp {}

pub async fn serve(
    wrapper: Option<PathBuf>,
    rustdesk_dir: Option<PathBuf>,
    password_file: Option<PathBuf>,
) -> anyhow::Result<()> {
    let provider = McpConfigProvider::new(wrapper, rustdesk_dir, password_file)?;
    let service = RustDeskMcp::new(provider)
        .serve(rmcp::transport::stdio())
        .await?;
    service.waiting().await?;
    Ok(())
}

fn make_progress_callback(
    peer: Peer<RoleServer>,
    token: Option<ProgressToken>,
    verb: &'static str,
) -> Option<ProgressCallback> {
    let token = token?;
    Some(Arc::new(move |done: u64, total: Option<u64>| {
        let peer = peer.clone();
        let token = token.clone();
        tokio::spawn(async move {
            let mut param = ProgressNotificationParam::new(token, done as f64);
            if let Some(t) = total {
                param = param.with_total(t as f64);
                let pct = if t > 0 {
                    (done as f64 / t as f64) * 100.0
                } else {
                    100.0
                };
                param = param.with_message(format!("{verb}: {done}/{t} bytes ({pct:.1}%)"));
            } else {
                param = param.with_message(format!("{verb}: {done} bytes"));
            }
            let _ = peer.notify_progress(param).await;
        });
    }))
}

fn tool_error(stage: &str, message: impl Into<String>) -> CallToolResult {
    CallToolResult::structured_error(json!({
        "ok": false,
        "stage": stage,
        "error": truncate_text(message.into())
    }))
}

fn session_error(stage: &str, message: impl Into<String>) -> CallToolResult {
    CallToolResult::structured_error(json!({
        "ok": false,
        "stage": stage,
        "error": truncate_text(message.into()),
        "replayed": false,
        "reconnect_on_next_call": true
    }))
}

pub fn truncate_text(mut value: String) -> String {
    if value.len() <= MAX_ERROR_BYTES {
        return value;
    }

    const SUFFIX: &str = "...<truncated>";
    let mut end = MAX_ERROR_BYTES.saturating_sub(SUFFIX.len());
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value.truncate(end);
    value.push_str(SUFFIX);
    value
}

fn unix_time_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncates_large_errors() {
        let value = truncate_text("x".repeat(MAX_ERROR_BYTES + 10));
        assert!(value.ends_with("...<truncated>"));
        assert!(value.len() <= MAX_ERROR_BYTES);
    }

    #[test]
    fn truncates_large_utf8_errors_without_panicking() {
        let value = truncate_text("错误".repeat(MAX_ERROR_BYTES));
        assert!(value.ends_with("...<truncated>"));
        assert!(value.is_char_boundary(value.len()));
        assert!(value.len() <= MAX_ERROR_BYTES);
    }

    #[test]
    fn generated_tools_include_expected_names_and_annotations() {
        let tools = RustDeskMcp::tool_router().list_all();
        assert_eq!(tools.len(), 8);

        let by_name = |name: &str| {
            tools
                .iter()
                .find(|t| t.name == name)
                .unwrap_or_else(|| panic!("missing tool {name}"))
        };

        let list_dev = by_name("rustdesk_list_devices");
        assert_eq!(
            list_dev.annotations.as_ref().and_then(|a| a.read_only_hint),
            Some(true)
        );

        let list_path = by_name("rustdesk_list_path");
        assert_eq!(
            list_path
                .annotations
                .as_ref()
                .and_then(|a| a.read_only_hint),
            Some(true)
        );

        let list_tun = by_name("rustdesk_list_tunnels");
        assert_eq!(
            list_tun.annotations.as_ref().and_then(|a| a.read_only_hint),
            Some(true)
        );

        let run_cmd = by_name("rustdesk_run_command");
        assert_eq!(
            run_cmd
                .annotations
                .as_ref()
                .and_then(|a| a.destructive_hint),
            Some(true)
        );
    }

    #[test]
    fn mcp_server_version_matches_package_version() {
        let provider = McpConfigProvider::new(None, None, None).unwrap();
        let server = RustDeskMcp::new(provider);
        assert_eq!(server.get_info().server_info.version, env!("CARGO_PKG_VERSION"));
    }
}
