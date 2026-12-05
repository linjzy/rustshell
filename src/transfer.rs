use crate::{
    config::{ConnectionConfig, McpConfigProvider},
    net::{
        connect_and_authenticate, peer_from_login_response, respond_to_test_delay, send_msg,
        ServiceTarget,
    },
    terminal::{is_windows_platform, posix_single_quote, TerminalSessionPool},
};
use anyhow::{bail, Context, Result};
use hbb_common::{
    fs, log,
    message_proto::*,
    protobuf::Message as ProtoMessage,
    tokio::{self, time},
    Stream,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fmt,
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, UNIX_EPOCH},
};
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio_util::sync::CancellationToken;

pub const FILE_RESUME_MIN_VERSION: &str = "1.4.2";
pub const TRANSFER_INITIAL_TIMEOUT: Duration = Duration::from_secs(45);
pub const TRANSFER_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
pub const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
pub const SESSION_START_FAILURE_COOLDOWN: Duration = Duration::from_secs(10);
pub const MAX_FILE_RESUME_RECONNECTS: usize = 32;
pub const MAX_SAME_HIGH_WATER_RECONNECTS: usize = 2;
const READ_DIR_TIMEOUT: Duration = Duration::from_secs(30);
const GREETING_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const CHUNK_FALLBACK_SIZE: u64 = 256 * 1024 * 1024; // 256 MiB per verified tail chunk

pub type ProgressCallback = Arc<dyn Fn(u64, Option<u64>) + Send + Sync>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileSnapshot {
    pub size: u64,
    pub modified_ns: u128,
}

impl FileSnapshot {
    pub fn capture(path: &Path) -> std::result::Result<Self, String> {
        let meta = std::fs::metadata(path)
            .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
        if !meta.is_file() {
            return Err(format!("not a regular file: {}", path.display()));
        }
        let modified_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        Ok(Self {
            size: meta.len(),
            modified_ns,
        })
    }
}

pub fn file_fingerprint_sync(path: &Path) -> std::result::Result<(FileSnapshot, String), String> {
    let snapshot_before = FileSnapshot::capture(path)?;
    let mut file =
        File::open(path).map_err(|err| format!("cannot open {}: {err}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 256 * 1024];
    let mut total_read = 0_u64;
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|err| format!("cannot hash {}: {err}", path.display()))?;
        if read == 0 {
            break;
        }
        total_read += read as u64;
        hasher.update(&buffer[..read]);
    }
    let snapshot_after = FileSnapshot::capture(path)?;
    if snapshot_after != snapshot_before || total_read != snapshot_before.size {
        return Err(format!(
            "file changed while computing SHA-256: {}",
            path.display()
        ));
    }
    Ok((snapshot_after, format!("{:x}", hasher.finalize())))
}

pub async fn file_fingerprint_async(
    path: PathBuf,
) -> std::result::Result<(FileSnapshot, String), String> {
    tokio::task::spawn_blocking(move || file_fingerprint_sync(&path))
        .await
        .map_err(|err| format!("hash worker panicked: {err}"))?
}

#[derive(Debug)]
pub struct TransferDisconnected {
    pub detail: String,
    pub progress_bytes: u64,
    pub attempt_bytes: u64,
}

impl fmt::Display for TransferDisconnected {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.detail)
    }
}

impl std::error::Error for TransferDisconnected {}

fn disconnected_during(
    operation: &str,
    detail: impl fmt::Display,
    progress_bytes: u64,
    attempt_bytes: u64,
) -> anyhow::Error {
    TransferDisconnected {
        detail: format!("[{operation}] {detail}"),
        progress_bytes,
        attempt_bytes,
    }
    .into()
}

pub fn is_transfer_disconnected(error: &anyhow::Error) -> bool {
    error.downcast_ref::<TransferDisconnected>().is_some()
}

pub fn transfer_disconnect_progress(error: &anyhow::Error) -> Option<u64> {
    error
        .downcast_ref::<TransferDisconnected>()
        .map(|err| err.progress_bytes)
}

pub fn transfer_disconnect_attempt_bytes(error: &anyhow::Error) -> Option<u64> {
    error
        .downcast_ref::<TransferDisconnected>()
        .map(|err| err.attempt_bytes)
}

pub fn transfer_idle_timeout(remote_ready_or_bytes: bool) -> Duration {
    if !remote_ready_or_bytes {
        TRANSFER_INITIAL_TIMEOUT
    } else {
        TRANSFER_IDLE_TIMEOUT
    }
}

pub fn file_resume_supported(remote_version: &str) -> bool {
    hbb_common::get_version_number(remote_version)
        >= hbb_common::get_version_number(FILE_RESUME_MIN_VERSION)
}

pub fn protocol_resume_offset(transferred_size: u64, total_size: u64) -> Result<u32> {
    if transferred_size > total_size {
        bail!("Resume size {transferred_size} exceeds file size {total_size}");
    }
    Ok(transferred_size.min(u64::from(u32::MAX)) as u32)
}

#[derive(Clone, Debug, Serialize)]
pub struct FileTransferStats {
    pub bytes: u64,
    pub resumed_from: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteEntryInfo {
    pub name: String,
    pub kind: &'static str,
    pub size: u64,
    pub modified_unix_sec: u64,
    pub is_hidden: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct PathListingOutcome {
    pub ok: bool,
    pub stage: &'static str,
    pub device_id: String,
    pub hostname: String,
    pub platform: String,
    pub remote_path: String,
    pub exists: bool,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry: Option<RemoteEntryInfo>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<RemoteEntryInfo>,
    pub session_channel: &'static str,
    pub session_reused: bool,
    pub connection_policy: &'static str,
}

fn map_file_entry(entry: &FileEntry) -> RemoteEntryInfo {
    let kind = match entry.entry_type.enum_value() {
        Ok(FileType::Dir) => "dir",
        Ok(FileType::DirLink) => "dir_link",
        Ok(FileType::DirDrive) => "drive",
        Ok(FileType::File) => "file",
        Ok(FileType::FileLink) => "file_link",
        Err(_) => "unknown",
    };
    RemoteEntryInfo {
        name: entry.name.clone(),
        kind,
        size: entry.size,
        modified_unix_sec: entry.modified_time,
        is_hidden: entry.is_hidden,
    }
}

pub fn split_remote_parent_and_name(path: &str) -> Option<(String, String)> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "/" || trimmed == "\\" {
        return None;
    }
    // Windows drive root e.g. "C:" or "C:\"
    if trimmed.len() <= 3
        && trimmed.as_bytes().get(1) == Some(&b':')
        && trimmed[2..].chars().all(|c| c == '\\' || c == '/')
    {
        return None;
    }

    let stripped = trimmed.trim_end_matches(['/', '\\']);
    if stripped.is_empty() {
        return None;
    }
    if stripped.len() == 2 && stripped.as_bytes()[1] == b':' {
        return None;
    }

    let sep_idx = stripped.rfind(['/', '\\'])?;
    let sep_char = stripped.as_bytes()[sep_idx] as char;
    let name = &stripped[sep_idx + 1..];
    if name.is_empty() {
        return None;
    }
    let raw_parent = &stripped[..sep_idx];
    let parent = if raw_parent.is_empty() {
        sep_char.to_string()
    } else if raw_parent.len() == 2 && raw_parent.as_bytes()[1] == b':' {
        format!("{raw_parent}{sep_char}")
    } else {
        raw_parent.to_owned()
    };
    Some((parent, name.to_owned()))
}

/// Upon `FileTransfer` login, RustDesk peers automatically execute `read_dir("", false)`
/// and emit an unsolicited `FileResponse::Dir` (with `id == 0`, pointing to the peer's home
/// directory) or `FileResponse::Error` (`id == 0`). Drain that single greeting frame so
/// subsequent `ReadDir` calls never read the login home-directory listing by mistake.
pub async fn drain_file_transfer_greeting(conn: &mut Stream) -> Result<()> {
    let deadline = time::Instant::now() + GREETING_DRAIN_TIMEOUT;
    loop {
        let incoming = match time::timeout_at(deadline, conn.next()).await {
            Ok(incoming) => incoming,
            Err(_) => return Ok(()),
        };
        let bytes = match incoming {
            Some(Ok(b)) => b,
            Some(Err(e)) => bail!("[file_greeting] stream error: {e}"),
            None => bail!("[file_greeting] connection closed by peer"),
        };
        let message = Message::parse_from_bytes(&bytes).context("[file_greeting] invalid protobuf")?;
        match message.union {
            Some(message::Union::FileResponse(resp)) => match resp.union {
                Some(file_response::Union::Dir(dir)) if dir.id == 0 => return Ok(()),
                Some(file_response::Union::Error(err)) if err.id == 0 => return Ok(()),
                _ => {}
            },
            Some(message::Union::TestDelay(delay)) => {
                respond_to_test_delay(conn, delay).await?;
            }
            Some(message::Union::LoginResponse(lr)) => {
                peer_from_login_response(lr)?;
            }
            Some(message::Union::MessageBox(mb)) if mb.msgtype == "error" => {
                bail!("Remote file session rejected connection: {}", mb.text);
            }
            _ => {}
        }
    }
}

fn normalize_remote_query_path(path: &str, is_windows: bool) -> String {
    let trimmed = path.trim();
    if is_windows && trimmed.len() == 2 && trimmed.as_bytes()[1] == b':' {
        return format!("{trimmed}\\");
    }
    trimmed.to_owned()
}

fn dir_path_matches_request(returned_path: &str, requested_path: &str, is_windows: bool) -> bool {
    if requested_path.is_empty() {
        return true;
    }
    let norm = |p: &str| -> String {
        let unified = p.trim().replace('\\', "/");
        if unified == "/" {
            "/".to_owned()
        } else {
            unified.trim_end_matches('/').to_owned()
        }
    };
    let a = norm(returned_path);
    let b = norm(requested_path);
    if is_windows {
        a.eq_ignore_ascii_case(&b)
    } else {
        a == b
    }
}

async fn send_read_dir_once(
    conn: &mut Stream,
    is_windows: bool,
    path: &str,
    include_hidden: bool,
    cancel: &CancellationToken,
) -> Result<std::result::Result<FileDirectory, String>> {
    let effective_path = normalize_remote_query_path(path, is_windows);
    let mut action = FileAction::new();
    action.set_read_dir(ReadDir {
        path: effective_path.clone(),
        include_hidden,
        ..Default::default()
    });
    let mut msg = Message::new();
    msg.set_file_action(action);
    send_msg(conn, &msg, "read_dir_request").await?;

    let deadline = time::Instant::now() + READ_DIR_TIMEOUT;
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => bail!("read_dir cancelled"),
            _ = time::sleep_until(deadline) => bail!("[read_dir] timed out after {}s", READ_DIR_TIMEOUT.as_secs()),
            incoming = conn.next() => {
                let bytes = match incoming {
                    Some(Ok(b)) => b,
                    Some(Err(e)) => bail!("[read_dir] stream error: {e}"),
                    None => bail!("[read_dir] connection closed by peer"),
                };
                let message = Message::parse_from_bytes(&bytes).context("[read_dir] invalid protobuf")?;
                match message.union {
                    Some(message::Union::FileResponse(resp)) => match resp.union {
                        Some(file_response::Union::Dir(dir)) if dir.id == 0 => {
                            if dir_path_matches_request(&dir.path, &effective_path, is_windows) {
                                return Ok(Ok(dir));
                            }
                            log::debug!(
                                "Ignoring unsolicited FileDirectory '{}' while waiting for '{}'",
                                dir.path,
                                effective_path
                            );
                        }
                        Some(file_response::Union::Error(err)) if err.id == 0 => {
                            return Ok(Err(err.error));
                        }
                        _ => {}
                    },
                    Some(message::Union::TestDelay(delay)) => {
                        respond_to_test_delay(conn, delay).await?;
                    }
                    Some(message::Union::LoginResponse(lr)) => {
                        peer_from_login_response(lr)?;
                    }
                    Some(message::Union::MessageBox(mb)) if mb.msgtype == "error" => {
                        return Ok(Err(mb.text));
                    }
                    _ => {}
                }
            }
        }
    }
}

pub async fn query_remote_path(
    conn: &mut Stream,
    remote_platform: &str,
    remote_path: &str,
    include_hidden: bool,
    cancel: &CancellationToken,
) -> Result<(bool, &'static str, Option<RemoteEntryInfo>, Vec<RemoteEntryInfo>)> {
    let is_win = is_windows_platform(remote_platform);
    match send_read_dir_once(conn, is_win, remote_path, include_hidden, cancel).await? {
        Ok(dir) => {
            let mut entries: Vec<RemoteEntryInfo> =
                dir.entries.iter().map(map_file_entry).collect();
            entries.sort_by(|a, b| a.name.cmp(&b.name));
            Ok((true, "dir", None, entries))
        }
        Err(_dir_err) => resolve_entry_via_parent(conn, is_win, remote_path, cancel).await,
    }
}

async fn resolve_entry_via_parent(
    conn: &mut Stream,
    is_windows: bool,
    remote_path: &str,
    cancel: &CancellationToken,
) -> Result<(bool, &'static str, Option<RemoteEntryInfo>, Vec<RemoteEntryInfo>)> {
    let Some((parent, name)) = split_remote_parent_and_name(remote_path) else {
        return Ok((false, "missing", None, Vec::new()));
    };
    let Ok(parent_dir) = send_read_dir_once(conn, is_windows, &parent, true, cancel).await? else {
        return Ok((false, "missing", None, Vec::new()));
    };
    let found = parent_dir
        .entries
        .iter()
        .find(|e| e.name == name)
        .or_else(|| {
            if is_windows {
                parent_dir
                    .entries
                    .iter()
                    .find(|e| e.name.eq_ignore_ascii_case(&name))
            } else {
                None
            }
        });
    match found {
        Some(entry) => {
            let info = map_file_entry(entry);
            if matches!(info.kind, "dir" | "dir_link" | "drive") {
                Ok((true, info.kind, None, Vec::new()))
            } else {
                Ok((true, info.kind, Some(info), Vec::new()))
            }
        }
        None => Ok((false, "missing", None, Vec::new())),
    }
}

pub async fn push_file_on_stream(
    conn: &mut Stream,
    job_id: i32,
    local: PathBuf,
    remote: String,
    remote_version: &str,
    cancel: &CancellationToken,
    progress_cb: Option<&ProgressCallback>,
) -> Result<FileTransferStats> {
    let metadata = std::fs::metadata(&local)
        .with_context(|| format!("Cannot read local file {}", local.display()))?;
    if !metadata.is_file() {
        bail!("Push source is not a file: {}", local.display());
    }
    if remote.is_empty() {
        bail!("Remote destination path cannot be empty");
    }

    let local_path = local
        .to_str()
        .context("Local source path is not valid UTF-8")?;
    let overwrite_detection =
        fs::can_enable_overwrite_detection(hbb_common::get_version_number(remote_version));
    let mut job = fs::TransferJob::new_read(
        job_id,
        fs::JobType::Generic,
        remote.clone(),
        fs::DataSource::FilePath(local.clone()),
        0,
        false,
        false,
        overwrite_detection,
    )?;
    if job.files().len() != 1 {
        bail!("Only single-file uploads are supported: {local_path}");
    }
    job.is_resume = file_resume_supported(remote_version);

    let files = job.files().clone();
    let total_size = job.total_size();
    let request = fs::new_receive(job_id, remote.clone(), 0, files, total_size);
    send_msg(conn, &request, "push_request")
        .await
        .map_err(|error| disconnected_during("push_request", error, 0, 0))?;

    let mut jobs = vec![job];
    let mut transferred = 0_u64;
    let mut finished_size = 0_u64;
    let mut resumed_from = 0_u64;
    let mut remote_confirmed_ready = !overwrite_detection;
    let mut last_progress = time::Instant::now();
    let mut last_reported = Instant::now() - Duration::from_secs(1);
    let mut local_done = false;
    let mut keepalive = time::interval_at(
        time::Instant::now() + Duration::from_secs(15),
        Duration::from_secs(15),
    );

    if let Some(cb) = progress_cb {
        cb(0, Some(total_size));
    }

    loop {
        let waiting_for_confirm = !local_done
            && jobs.iter().any(|j| {
                j.enable_overwrite_detection_flag() && !j.file_confirmed() && j.file_is_waiting()
            });
        let can_pump_send = !local_done && !waiting_for_confirm;
        let idle_window = transfer_idle_timeout(
            remote_confirmed_ready && finished_size.saturating_sub(resumed_from) > 0,
        );

        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                send_cancel_job(conn, job_id).await.ok();
                bail!("[push] transfer cancelled");
            }
            result = conn.next() => {
                let bytes = match result {
                    Some(Ok(bytes)) => bytes,
                    Some(Err(error)) => {
                        let persisted = if remote_confirmed_ready { finished_size } else { 0 };
                        let attempt = if remote_confirmed_ready { finished_size.saturating_sub(resumed_from) } else { 0 };
                        return Err(disconnected_during("push", format!("stream error: {error}"), persisted, attempt));
                    }
                    None => {
                        let persisted = if remote_confirmed_ready { finished_size } else { 0 };
                        let attempt = if remote_confirmed_ready { finished_size.saturating_sub(resumed_from) } else { 0 };
                        return Err(disconnected_during("push", "connection closed by peer", persisted, attempt));
                    }
                };
                let (made_progress, remote_done, confirmed_offset) =
                    handle_push_message(conn, job_id, &mut jobs, bytes, resumed_from).await?;
                if let Some(offset) = confirmed_offset {
                    remote_confirmed_ready = true;
                    resumed_from = resumed_from.max(offset);
                    finished_size = finished_size.max(offset);
                }
                if made_progress {
                    last_progress = time::Instant::now();
                }
                if remote_done {
                    if !local_done {
                        bail!("Remote completed upload before all local data was sent");
                    }
                    break;
                }
            }
            _ = keepalive.tick() => {
                let persisted = if remote_confirmed_ready { finished_size } else { 0 };
                let attempt = if remote_confirmed_ready { finished_size.saturating_sub(resumed_from) } else { 0 };
                send_msg(conn, &Message::new(), "push_keepalive")
                    .await
                    .map_err(|error| disconnected_during("push_keepalive", error, persisted, attempt))?;
            }
            _ = time::sleep_until(last_progress + idle_window) => {
                let persisted = if remote_confirmed_ready { finished_size } else { 0 };
                let attempt = if remote_confirmed_ready { finished_size.saturating_sub(resumed_from) } else { 0 };
                return Err(disconnected_during(
                    "push",
                    format!("made no progress for {} seconds", idle_window.as_secs()),
                    persisted,
                    attempt,
                ));
            }
            _ = async {}, if can_pump_send => {
                if let Err(error) = fs::handle_read_jobs(&mut jobs, conn).await {
                    let current_finished = jobs.iter().map(|job| job.finished_size()).sum::<u64>();
                    let persisted = if remote_confirmed_ready { current_finished } else { 0 };
                    let attempt = if remote_confirmed_ready { current_finished.saturating_sub(resumed_from) } else { 0 };
                    return Err(disconnected_during("push_send", error, persisted, attempt));
                }
                let current = jobs.iter().map(|job| job.transferred()).sum();
                finished_size = if jobs.is_empty() {
                    total_size
                } else {
                    jobs.iter().map(|job| job.finished_size()).sum()
                };
                if current != transferred || jobs.is_empty() {
                    transferred = current;
                    if remote_confirmed_ready {
                        last_progress = time::Instant::now();
                    }
                    if let Some(cb) = progress_cb {
                        if last_reported.elapsed() >= Duration::from_millis(250) || jobs.is_empty() {
                            cb(finished_size, Some(total_size));
                            last_reported = Instant::now();
                        }
                    }
                }
                local_done = jobs.is_empty();
                tokio::task::yield_now().await;
            }
        }
    }

    if let Some(cb) = progress_cb {
        cb(total_size, Some(total_size));
    }

    Ok(FileTransferStats {
        bytes: total_size,
        resumed_from,
    })
}

trait TransferJobExt {
    fn enable_overwrite_detection_flag(&self) -> bool;
}

impl TransferJobExt for fs::TransferJob {
    fn enable_overwrite_detection_flag(&self) -> bool {
        // `job_completed()` in hbb_common returns `!enable_overwrite_detection || (!file_confirmed && !file_is_waiting)`
        // When `file_is_waiting()` is true, `enable_overwrite_detection` is necessarily true.
        self.file_is_waiting() || !self.job_completed()
    }
}

async fn send_cancel_job(conn: &mut Stream, job_id: i32) -> Result<()> {
    let mut action = FileAction::new();
    action.set_cancel(FileTransferCancel {
        id: job_id,
        ..Default::default()
    });
    let mut msg = Message::new();
    msg.set_file_action(action);
    send_msg(conn, &msg, "cancel_transfer_job").await
}

async fn handle_push_message(
    conn: &mut Stream,
    job_id: i32,
    jobs: &mut [fs::TransferJob],
    bytes: hbb_common::bytes::BytesMut,
    resumed_from: u64,
) -> Result<(bool, bool, Option<u64>)> {
    let message = Message::parse_from_bytes(&bytes).context("[push] invalid message")?;
    match message.union {
        Some(message::Union::TestDelay(delay)) => {
            let progress = jobs.iter().map(|job| job.finished_size()).sum();
            respond_to_test_delay(conn, delay).await.map_err(|error| {
                disconnected_during(
                    "push_test_delay",
                    error,
                    progress,
                    progress.saturating_sub(resumed_from),
                )
            })?;
            Ok((false, false, None))
        }
        Some(message::Union::FileAction(action)) => {
            if let Some(file_action::Union::SendConfirm(confirm)) = action.union {
                if confirm.id == job_id {
                    let job = fs::get_job(job_id, jobs)
                        .context("Push confirmation arrived after the job ended")?;
                    let offset = confirmed_offset(&confirm, job.total_size())?;
                    job.confirm(&confirm).await;
                    return Ok((true, false, Some(offset)));
                }
            }
            Ok((false, false, None))
        }
        Some(message::Union::FileResponse(response)) => match response.union {
            Some(file_response::Union::Digest(digest)) if digest.id == job_id => {
                let job =
                    fs::get_job(job_id, jobs).context("Push digest arrived after the job ended")?;
                let offset = if job.is_resume && digest.is_identical {
                    protocol_resume_offset(digest.transferred_size, job.total_size())?
                } else {
                    0
                };
                let confirm = FileTransferSendConfirmRequest {
                    id: job_id,
                    file_num: digest.file_num,
                    union: Some(file_transfer_send_confirm_request::Union::OffsetBlk(offset)),
                    ..Default::default()
                };
                if offset > 0 {
                    log::info!("Resuming upload at byte offset {offset}");
                }
                job.confirm(&confirm).await;
                send_msg(
                    conn,
                    &fs::new_send_confirm(confirm),
                    "push_overwrite_confirm",
                )
                .await
                .map_err(|error| disconnected_during("push_confirm", error, u64::from(offset), 0))?;
                Ok((true, false, Some(u64::from(offset))))
            }
            Some(file_response::Union::Done(done)) if done.id == job_id => Ok((true, true, None)),
            Some(file_response::Union::Error(error)) if error.id == job_id => {
                bail!("Remote upload failed: {}", error.error)
            }
            _ => Ok((false, false, None)),
        },
        Some(message::Union::LoginResponse(response)) => {
            peer_from_login_response(response)?;
            Ok((false, false, None))
        }
        Some(message::Union::MessageBox(message)) if message.msgtype == "error" => {
            bail!("Remote upload failed: {}", message.text)
        }
        _ => Ok((false, false, None)),
    }
}

fn confirmed_offset(confirm: &FileTransferSendConfirmRequest, total_size: u64) -> Result<u64> {
    let offset = match confirm.union.as_ref() {
        Some(file_transfer_send_confirm_request::Union::OffsetBlk(offset)) => u64::from(*offset),
        _ => 0,
    };
    if offset > total_size {
        bail!("Remote resume offset {offset} exceeds upload size {total_size}");
    }
    Ok(offset)
}

pub async fn pull_file_on_stream(
    conn: &mut Stream,
    job_id: i32,
    remote: String,
    local: PathBuf,
    remote_version: &str,
    cancel: &CancellationToken,
    progress_cb: Option<&ProgressCallback>,
) -> Result<FileTransferStats> {
    if remote.is_empty() {
        bail!("Remote source path cannot be empty");
    }
    if local.is_dir() {
        bail!("Pull destination is a directory: {}", local.display());
    }
    let local_path = local
        .to_str()
        .context("Local destination path is not valid UTF-8")?;
    let overwrite_detection =
        fs::can_enable_overwrite_detection(hbb_common::get_version_number(remote_version));
    let mut job = fs::TransferJob::new_write(
        job_id,
        fs::JobType::Generic,
        remote.clone(),
        fs::DataSource::FilePath(local.clone()),
        0,
        false,
        true,
        overwrite_detection,
    );
    job.is_resume = file_resume_supported(remote_version);

    let request = fs::new_send(job_id, fs::JobType::Generic, remote.clone(), 0, false);
    send_msg(conn, &request, "pull_request")
        .await
        .map_err(|error| disconnected_during("pull_request", error, 0, 0))?;

    let result = pull_file_loop(conn, job_id, &mut job, local_path, cancel, progress_cb).await;
    let (expected_size, resumed_from) = match result {
        Ok(result) => result,
        Err(error) => {
            if !job.is_resume {
                job.remove_download_file();
            }
            return Err(error);
        }
    };
    job.modify_time();
    drop(job);

    let metadata = std::fs::metadata(&local)
        .with_context(|| format!("Downloaded file was not finalized at {local_path}"))?;
    if !metadata.is_file() || metadata.len() != expected_size {
        bail!(
            "Downloaded file size mismatch at {}: expected {}, got {}",
            local.display(),
            expected_size,
            metadata.len()
        );
    }
    if let Some(cb) = progress_cb {
        cb(expected_size, Some(expected_size));
    }
    Ok(FileTransferStats {
        bytes: expected_size,
        resumed_from,
    })
}

async fn pull_file_loop(
    conn: &mut Stream,
    job_id: i32,
    job: &mut fs::TransferJob,
    local_path: &str,
    cancel: &CancellationToken,
    progress_cb: Option<&ProgressCallback>,
) -> Result<(u64, u64)> {
    let mut expected_size = None;
    let mut resumed_from = 0_u64;
    let mut attempt_bytes = 0_u64;
    let mut last_progress = time::Instant::now();
    let mut last_reported = Instant::now() - Duration::from_secs(1);
    let mut keepalive = time::interval_at(
        time::Instant::now() + Duration::from_secs(15),
        Duration::from_secs(15),
    );

    loop {
        let idle_window = transfer_idle_timeout(attempt_bytes > 0);
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                send_cancel_job(conn, job_id).await.ok();
                bail!("[pull] transfer cancelled");
            }
            result = conn.next() => {
                let bytes = match result {
                    Some(Ok(bytes)) => bytes,
                    Some(Err(error)) => {
                        return Err(disconnected_during(
                            "pull",
                            format!("stream error: {error}"),
                            job.finished_size(),
                            attempt_bytes,
                        ))
                    }
                    None => {
                        return Err(disconnected_during(
                            "pull",
                            "connection closed by peer",
                            job.finished_size(),
                            attempt_bytes,
                        ))
                    }
                };
                let message = Message::parse_from_bytes(&bytes).context("[pull] invalid message")?;
                match message.union {
                    Some(message::Union::TestDelay(delay)) => {
                        respond_to_test_delay(conn, delay)
                            .await
                            .map_err(|error| disconnected_during(
                                "pull_test_delay",
                                error,
                                job.finished_size(),
                                attempt_bytes,
                            ))?;
                    }
                    Some(message::Union::FileResponse(response)) => match response.union {
                        Some(file_response::Union::Dir(directory)) if directory.id == job_id => {
                            if expected_size.is_some() {
                                bail!("Remote sent duplicate file metadata for pull job");
                            }
                            if directory.entries.len() != 1 {
                                bail!(
                                    "Pull supports one file, but the remote path contains {} entries",
                                    directory.entries.len()
                                );
                            }
                            let entry = &directory.entries[0];
                            if entry.entry_type.enum_value() != Ok(FileType::File) {
                                bail!("Remote source is not a regular file");
                            }
                            expected_size = Some(entry.size);
                            job.set_files(directory.entries.to_vec())?;
                            if let Some(cb) = progress_cb {
                                cb(0, Some(entry.size));
                            }
                            last_progress = time::Instant::now();
                        }
                        Some(file_response::Union::Digest(digest)) if digest.id == job_id => {
                            job.set_digest(digest.file_size, digest.last_modified);
                            let offset = match fs::is_write_need_confirmation(
                                job.is_resume,
                                local_path,
                                &digest,
                            )? {
                                fs::DigestCheckResult::NeedConfirm(local_digest)
                                    if local_digest.is_identical
                                        && local_digest.transferred_size > 0
                                        && local_digest.transferred_size <= digest.file_size =>
                                {
                                    u64::from(protocol_resume_offset(
                                        local_digest.transferred_size,
                                        digest.file_size,
                                    )?)
                                }
                                _ => 0,
                            };
                            let confirm = FileTransferSendConfirmRequest {
                                id: job_id,
                                file_num: digest.file_num,
                                union: Some(file_transfer_send_confirm_request::Union::OffsetBlk(
                                    offset as _,
                                )),
                                ..Default::default()
                            };
                            if offset > 0 {
                                log::info!("Resuming download at byte offset {offset}");
                            }
                            job.confirm(&confirm).await;
                            send_msg(conn, &fs::new_send_confirm(confirm), "pull_overwrite_confirm")
                                .await
                                .map_err(|error| disconnected_during(
                                    "pull_confirm",
                                    error,
                                    job.finished_size(),
                                    attempt_bytes,
                                ))?;
                            resumed_from = resumed_from.max(offset);
                            last_progress = time::Instant::now();
                        }
                        Some(file_response::Union::Block(block)) if block.id == job_id => {
                            if expected_size.is_none() {
                                bail!("Remote sent file data before file metadata");
                            }
                            let before = job.finished_size();
                            job.write(block).await?;
                            attempt_bytes = attempt_bytes
                                .saturating_add(job.finished_size().saturating_sub(before));
                            last_progress = time::Instant::now();
                            if let Some(cb) = progress_cb {
                                if last_reported.elapsed() >= Duration::from_millis(250) {
                                    cb(job.finished_size(), expected_size);
                                    last_reported = Instant::now();
                                }
                            }
                        }
                        Some(file_response::Union::Done(done)) if done.id == job_id => {
                            return Ok((
                                expected_size.context("Remote completed pull without file metadata")?,
                                resumed_from,
                            ));
                        }
                        Some(file_response::Union::Error(error)) if error.id == job_id => {
                            bail!("Remote download failed: {}", error.error)
                        }
                        _ => {}
                    },
                    Some(message::Union::LoginResponse(response)) => {
                        peer_from_login_response(response)?;
                    }
                    Some(message::Union::MessageBox(message)) if message.msgtype == "error" => {
                        bail!("Remote download failed: {}", message.text)
                    }
                    _ => {}
                }
            }
            _ = keepalive.tick() => {
                send_msg(conn, &Message::new(), "pull_keepalive")
                    .await
                    .map_err(|error| disconnected_during(
                        "pull_keepalive",
                        error,
                        job.finished_size(),
                        attempt_bytes,
                    ))?;
            }
            _ = time::sleep_until(last_progress + idle_window) => {
                return Err(disconnected_during(
                    "pull",
                    format!("made no progress for {} seconds", idle_window.as_secs()),
                    job.finished_size(),
                    attempt_bytes,
                ));
            }
        }
    }
}

// ── In-Process Per-Device File Session Pool ────────────────────────────

enum FileActorCommand {
    QueryPath {
        remote_path: String,
        include_hidden: bool,
        session_reused: bool,
        cancel: CancellationToken,
        reply: oneshot::Sender<Result<PathListingOutcome, String>>,
    },
    Transfer {
        is_upload: bool,
        local_path: PathBuf,
        remote_path: String,
        overwrite: bool,
        session_reused: bool,
        cancel: CancellationToken,
        progress_cb: Option<ProgressCallback>,
        reply: oneshot::Sender<(Value, bool)>,
    },
}

struct StartCooldown {
    retry_after: Instant,
    error: String,
}

type FileSlot = Arc<Mutex<Option<mpsc::Sender<FileActorCommand>>>>;

pub struct TransferJobSpec {
    pub is_upload: bool,
    pub local_path: PathBuf,
    pub remote_path: String,
    pub overwrite: bool,
    pub cancel: CancellationToken,
    pub progress_cb: Option<ProgressCallback>,
}

#[derive(Clone)]
pub struct FileSessionPool {
    config: McpConfigProvider,
    slots: Arc<Mutex<HashMap<String, FileSlot>>>,
    cooldowns: Arc<Mutex<HashMap<String, StartCooldown>>>,
}

impl FileSessionPool {
    pub fn new(config: McpConfigProvider) -> Self {
        Self {
            config,
            slots: Arc::new(Mutex::new(HashMap::new())),
            cooldowns: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    async fn device_slot(&self, device_id: &str) -> FileSlot {
        let mut slots = self.slots.lock().await;
        slots
            .entry(device_id.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(None)))
            .clone()
    }

    pub async fn list_path(
        &self,
        device_id: &str,
        remote_path: String,
        include_hidden: bool,
        cancel: CancellationToken,
    ) -> Result<PathListingOutcome, String> {
        let slot = self.device_slot(device_id).await;
        let mut guard = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err("path query cancelled before acquiring file session".to_owned()),
            g = slot.lock() => g,
        };

        let session_reused = self.ensure_actor(device_id, &mut guard).await?;
        let tx = guard.as_ref().expect("file actor ready").clone();
        let (reply_tx, reply_rx) = oneshot::channel();
        if tx
            .send(FileActorCommand::QueryPath {
                remote_path,
                include_hidden,
                session_reused,
                cancel: cancel.clone(),
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            *guard = None;
            return Err("file session closed before accepting path query".to_owned());
        }

        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                *guard = None;
                Err("path query cancelled by MCP client".to_owned())
            }
            res = reply_rx => match res {
                Ok(Ok(outcome)) => Ok(outcome),
                Ok(Err(err)) => {
                    *guard = None;
                    Err(err)
                }
                Err(_) => {
                    *guard = None;
                    Err("file session terminated unexpectedly during path query".to_owned())
                }
            }
        }
    }

    /// Execute one transfer attempt on the device's reusable FileActor.
    async fn single_transfer_attempt(
        &self,
        device_id: &str,
        spec: TransferJobSpec,
    ) -> Result<Value, String> {
        let slot = self.device_slot(device_id).await;
        let mut guard = tokio::select! {
            biased;
            _ = spec.cancel.cancelled() => return Err("file transfer cancelled before acquiring session".to_owned()),
            g = slot.lock() => g,
        };

        let session_reused = self.ensure_actor(device_id, &mut guard).await?;
        let tx = guard.as_ref().expect("file actor ready").clone();
        let (reply_tx, reply_rx) = oneshot::channel();
        let cancel = spec.cancel.clone();
        if tx
            .send(FileActorCommand::Transfer {
                is_upload: spec.is_upload,
                local_path: spec.local_path,
                remote_path: spec.remote_path,
                overwrite: spec.overwrite,
                session_reused,
                cancel: spec.cancel,
                progress_cb: spec.progress_cb,
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            *guard = None;
            return Err("file session closed before accepting transfer".to_owned());
        }

        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                *guard = None;
                Err("file transfer cancelled by MCP client".to_owned())
            }
            res = reply_rx => match res {
                Ok((value, disconnect_actor)) => {
                    if disconnect_actor {
                        *guard = None;
                    }
                    Ok(value)
                }
                Err(_) => {
                    *guard = None;
                    Err("file session terminated unexpectedly during transfer".to_owned())
                }
            }
        }
    }

    pub async fn transfer_with_resume(
        &self,
        device_id: &str,
        spec: TransferJobSpec,
        terminal_pool: Option<&TerminalSessionPool>,
    ) -> Result<Value, String> {
        let is_upload = spec.is_upload;
        let local_path = spec.local_path;
        let remote_path = spec.remote_path;
        let overwrite = spec.overwrite;
        let cancel = spec.cancel;
        let progress_cb = spec.progress_cb;

        let mut resume_reconnects = 0_usize;
        let mut same_high_water_reconnects = 0_usize;
        let mut initial_session_reused: Option<bool> = None;
        let mut last_progress = if !is_upload {
            std::fs::metadata(format!("{}.download", local_path.display()))
                .map(|m| m.len())
                .unwrap_or(0)
        } else {
            0
        };

        loop {
            // Once a resume is active (`resume_reconnects > 0`), destination overwrite is inherently authorized.
            let attempt_overwrite = overwrite || resume_reconnects > 0;
            let mut value = self
                .single_transfer_attempt(
                    device_id,
                    TransferJobSpec {
                        is_upload,
                        local_path: local_path.clone(),
                        remote_path: remote_path.clone(),
                        overwrite: attempt_overwrite,
                        cancel: cancel.clone(),
                        progress_cb: progress_cb.clone(),
                    },
                )
                .await?;

            if initial_session_reused.is_none() {
                initial_session_reused = value.get("session_reused").and_then(Value::as_bool);
            }

            let can_resume = file_response_can_resume(&value);
            let progress = value
                .get("progress_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(last_progress);
            let made_progress = file_response_made_progress(&value, last_progress);

            if can_resume && file_response_only_replayed_u32_tail(&value, last_progress) {
                same_high_water_reconnects += 1;
            } else if progress > last_progress {
                same_high_water_reconnects = 0;
            }

            let tail_stalled = same_high_water_reconnects >= MAX_SAME_HIGH_WATER_RECONNECTS;

            if can_resume
                && made_progress
                && !tail_stalled
                && resume_reconnects < MAX_FILE_RESUME_RECONNECTS
            {
                last_progress = last_progress.max(progress);
                resume_reconnects += 1;
                continue;
            }

            // Built-in automatic >4 GiB verified tail chunk completion!
            if tail_stalled {
                if let Some(term_pool) = terminal_pool {
                    match complete_u32_tail_via_verified_chunks(
                        device_id,
                        is_upload,
                        &local_path,
                        &remote_path,
                        self,
                        term_pool,
                        &cancel,
                        progress_cb.as_ref(),
                    )
                    .await
                    {
                        Ok(final_bytes) => {
                            let hostname = value
                                .get("hostname")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_owned();
                            let platform = value
                                .get("platform")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_owned();
                            return Ok(json!({
                                "ok": true,
                                "operation": if is_upload { "push" } else { "pull" },
                                "device_id": device_id,
                                "hostname": hostname,
                                "platform": platform,
                                "local_path": local_path.display().to_string(),
                                "remote_path": remote_path,
                                "bytes": final_bytes,
                                "resumed": true,
                                "resumed_from": last_progress.max(progress),
                                "resume_reconnects": resume_reconnects,
                                "automatic_resume_limit": MAX_FILE_RESUME_RECONNECTS,
                                "same_high_water_reconnects": same_high_water_reconnects,
                                "same_high_water_limit": MAX_SAME_HIGH_WATER_RECONNECTS,
                                "chunk_fallback_required": false,
                                "chunk_fallback_used": true,
                                "initial_session_reused": initial_session_reused.unwrap_or(false),
                                "session_reused": true,
                                "session_channel": "file",
                                "connection_policy": "reuse_until_disconnect_or_300s_idle",
                                "replayed": false,
                                "resume_stalled": false,
                                "resume_exhausted": false,
                                "stage": "transfer_completed"
                            }));
                        }
                        Err(chunk_err) => {
                            if let Some(obj) = value.as_object_mut() {
                                obj.insert("chunk_fallback_attempted".to_owned(), Value::Bool(true));
                                obj.insert(
                                    "chunk_fallback_error".to_owned(),
                                    Value::String(chunk_err),
                                );
                            }
                        }
                    }
                }
            }

            if let Some(object) = value.as_object_mut() {
                object.insert(
                    "resume_reconnects".to_owned(),
                    Value::from(resume_reconnects as u64),
                );
                object.insert(
                    "automatic_resume_limit".to_owned(),
                    Value::from(MAX_FILE_RESUME_RECONNECTS as u64),
                );
                object.insert(
                    "same_high_water_reconnects".to_owned(),
                    Value::from(same_high_water_reconnects as u64),
                );
                object.insert(
                    "same_high_water_limit".to_owned(),
                    Value::from(MAX_SAME_HIGH_WATER_RECONNECTS as u64),
                );
                object.insert(
                    "chunk_fallback_required".to_owned(),
                    Value::Bool(tail_stalled),
                );
                object.insert(
                    "initial_session_reused".to_owned(),
                    Value::Bool(initial_session_reused.unwrap_or(false)),
                );
                object.insert("replayed".to_owned(), Value::Bool(false));
                object.insert(
                    "resume_stalled".to_owned(),
                    Value::Bool(can_resume && (!made_progress || tail_stalled)),
                );
                object.insert(
                    "resume_exhausted".to_owned(),
                    Value::Bool(
                        can_resume
                            && made_progress
                            && !tail_stalled
                            && resume_reconnects == MAX_FILE_RESUME_RECONNECTS,
                    ),
                );
            }
            return Ok(value);
        }
    }

    async fn ensure_actor(
        &self,
        device_id: &str,
        guard: &mut Option<mpsc::Sender<FileActorCommand>>,
    ) -> Result<bool, String> {
        if let Some(existing) = guard.as_ref() {
            if !existing.is_closed() {
                return Ok(true);
            }
            *guard = None;
        }
        self.check_cooldown(device_id).await?;
        let cfg = match self.config.resolve_device_config(device_id).await {
            Ok(cfg) => cfg,
            Err(err) => {
                let msg = format!("{err:#}");
                self.record_failure(device_id, &msg).await;
                return Err(msg);
            }
        };
        match spawn_file_actor(device_id.to_owned(), cfg).await {
            Ok(tx) => {
                self.clear_cooldown(device_id).await;
                *guard = Some(tx);
                Ok(false)
            }
            Err(err) => {
                let msg = format!("{err:#}");
                self.record_failure(device_id, &msg).await;
                Err(msg)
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
                    "file session startup retry suppressed for {rem:.1}s after previous failure: {}",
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

async fn spawn_file_actor(
    device_id: String,
    cfg: ConnectionConfig,
) -> Result<mpsc::Sender<FileActorCommand>> {
    let mut session =
        connect_and_authenticate(&device_id, &cfg, ServiceTarget::FileTransfer).await?;
    drain_file_transfer_greeting(&mut session.stream).await?;
    let (tx, mut rx) = mpsc::channel::<FileActorCommand>(8);

    tokio::spawn(async move {
        let mut next_job_id: i32 = 1;
        let mut last_activity = time::Instant::now();
        let mut keepalive = time::interval_at(
            time::Instant::now() + Duration::from_secs(15),
            Duration::from_secs(15),
        );

        loop {
            tokio::select! {
                maybe_cmd = rx.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        break;
                    };
                    match cmd {
                        FileActorCommand::QueryPath {
                            remote_path,
                            include_hidden,
                            session_reused,
                            cancel,
                            reply,
                        } => {
                            if cancel.is_cancelled() {
                                break;
                            }
                            let res = query_remote_path(
                                &mut session.stream,
                                &session.peer.platform,
                                &remote_path,
                                include_hidden,
                                &cancel,
                            )
                            .await;
                            last_activity = time::Instant::now();
                            match res {
                                Ok((exists, kind, entry, entries)) => {
                                    let _ = reply.send(Ok(PathListingOutcome {
                                        ok: true,
                                        stage: "path_queried",
                                        device_id: session.device_id.clone(),
                                        hostname: session.peer.hostname.clone(),
                                        platform: session.peer.platform.clone(),
                                        remote_path,
                                        exists,
                                        kind,
                                        entry,
                                        entries,
                                        session_channel: "file",
                                        session_reused,
                                        connection_policy: "reuse_until_disconnect_or_300s_idle",
                                    }));
                                }
                                Err(err) => {
                                    let _ = reply.send(Err(format!("{err:#}")));
                                    break;
                                }
                            }
                        }
                        FileActorCommand::Transfer {
                            is_upload,
                            local_path,
                            remote_path,
                            overwrite,
                            session_reused,
                            cancel,
                            progress_cb,
                            reply,
                        } => {
                            if cancel.is_cancelled() {
                                break;
                            }

                            // Non-overwrite safety guard without touching a terminal!
                            if !overwrite {
                                if is_upload {
                                    match query_remote_path(
                                        &mut session.stream,
                                        &session.peer.platform,
                                        &remote_path,
                                        true,
                                        &cancel,
                                    )
                                    .await
                                    {
                                        Ok((true, kind, _, _)) => {
                                            let _ = reply.send((
                                                json!({
                                                    "ok": false,
                                                    "operation": "push",
                                                    "device_id": session.device_id,
                                                    "hostname": session.peer.hostname,
                                                    "platform": session.peer.platform,
                                                    "local_path": local_path.display().to_string(),
                                                    "remote_path": remote_path,
                                                    "stage": "remote_exists",
                                                    "error": format!("remote destination already exists ({kind}) and overwrite=false"),
                                                    "session_channel": "file",
                                                    "session_reused": session_reused,
                                                    "connection_policy": "reuse_until_disconnect_or_300s_idle",
                                                    "reconnect_on_next_call": false
                                                }),
                                                false,
                                            ));
                                            last_activity = time::Instant::now();
                                            continue;
                                        }
                                        Ok((false, _, _, _)) => {}
                                        Err(err) => {
                                            let _ = reply.send((
                                                json!({
                                                    "ok": false,
                                                    "operation": "push",
                                                    "device_id": session.device_id,
                                                    "hostname": session.peer.hostname,
                                                    "platform": session.peer.platform,
                                                    "stage": "session_disconnected",
                                                    "error": format!("{err:#}"),
                                                    "session_channel": "file",
                                                    "session_reused": session_reused,
                                                    "reconnect_on_next_call": true
                                                }),
                                                true,
                                            ));
                                            break;
                                        }
                                    }
                                } else if local_path.exists() {
                                    let _ = reply.send((
                                        json!({
                                            "ok": false,
                                            "operation": "pull",
                                            "device_id": session.device_id,
                                            "hostname": session.peer.hostname,
                                            "platform": session.peer.platform,
                                            "local_path": local_path.display().to_string(),
                                            "remote_path": remote_path,
                                            "stage": "local_exists",
                                            "error": format!("local destination already exists ({}) and overwrite=false", local_path.display()),
                                            "session_channel": "file",
                                            "session_reused": session_reused,
                                            "connection_policy": "reuse_until_disconnect_or_300s_idle",
                                            "reconnect_on_next_call": false
                                        }),
                                        false,
                                    ));
                                    last_activity = time::Instant::now();
                                    continue;
                                }
                            }

                            let job_id = next_job_id;
                            next_job_id = next_job_id.wrapping_add(1).max(1);
                            let op_name = if is_upload { "push" } else { "pull" };
                            let xfer_res = if is_upload {
                                push_file_on_stream(
                                    &mut session.stream,
                                    job_id,
                                    local_path.clone(),
                                    remote_path.clone(),
                                    &session.peer.version,
                                    &cancel,
                                    progress_cb.as_ref(),
                                )
                                .await
                            } else {
                                pull_file_on_stream(
                                    &mut session.stream,
                                    job_id,
                                    remote_path.clone(),
                                    local_path.clone(),
                                    &session.peer.version,
                                    &cancel,
                                    progress_cb.as_ref(),
                                )
                                .await
                            };
                            last_activity = time::Instant::now();

                            match xfer_res {
                                Ok(stats) => {
                                    let _ = reply.send((
                                        json!({
                                            "ok": true,
                                            "operation": op_name,
                                            "device_id": session.device_id,
                                            "hostname": session.peer.hostname,
                                            "platform": session.peer.platform,
                                            "local_path": local_path.display().to_string(),
                                            "remote_path": remote_path,
                                            "bytes": stats.bytes,
                                            "resumed": stats.resumed_from > 0,
                                            "resumed_from": stats.resumed_from,
                                            "stage": "transfer_completed",
                                            "session_channel": "file",
                                            "session_reused": session_reused,
                                            "connection_policy": "reuse_until_disconnect_or_300s_idle",
                                            "reconnect_on_next_call": false
                                        }),
                                        false,
                                    ));
                                }
                                Err(error) => {
                                    let resume_supported = file_resume_supported(&session.peer.version);
                                    let disconnected = is_transfer_disconnected(&error) || cancel.is_cancelled();
                                    let stage = if is_transfer_disconnected(&error) {
                                        "session_disconnected"
                                    } else {
                                        "transfer_failed"
                                    };
                                    let progress_bytes = if !is_upload {
                                        std::fs::metadata(format!("{}.download", local_path.display()))
                                            .map(|m| m.len())
                                            .unwrap_or(0)
                                    } else {
                                        transfer_disconnect_progress(&error).unwrap_or(0)
                                    };
                                    let attempt_bytes = transfer_disconnect_attempt_bytes(&error).unwrap_or(0);
                                    let partial_preserved = resume_supported && progress_bytes > 0;
                                    let _ = reply.send((
                                        json!({
                                            "ok": false,
                                            "operation": op_name,
                                            "device_id": session.device_id,
                                            "hostname": session.peer.hostname,
                                            "platform": session.peer.platform,
                                            "local_path": local_path.display().to_string(),
                                            "remote_path": remote_path,
                                            "stage": stage,
                                            "error": format!("{error:#}"),
                                            "replayed": false,
                                            "resume_supported": resume_supported,
                                            "partial_preserved": partial_preserved,
                                            "progress_bytes": progress_bytes,
                                            "attempt_bytes": attempt_bytes,
                                            "session_channel": "file",
                                            "session_reused": session_reused,
                                            "connection_policy": "reuse_until_disconnect_or_300s_idle",
                                            "reconnect_on_next_call": disconnected
                                        }),
                                        disconnected,
                                    ));
                                    if disconnected {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                incoming = session.stream.next() => {
                    let Some(Ok(bytes)) = incoming else {
                        break;
                    };
                    let Ok(message) = Message::parse_from_bytes(&bytes) else {
                        break;
                    };
                    match message.union {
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
                    break;
                }
            }
        }
    });

    Ok(tx)
}

pub fn file_response_can_resume(value: &Value) -> bool {
    value.get("stage").and_then(Value::as_str) == Some("session_disconnected")
        && value.get("resume_supported").and_then(Value::as_bool) == Some(true)
        && value.get("partial_preserved").and_then(Value::as_bool) == Some(true)
}

pub fn file_response_made_progress(value: &Value, last_progress: u64) -> bool {
    value
        .get("progress_bytes")
        .and_then(Value::as_u64)
        .is_some_and(|progress| progress > last_progress)
        || value
            .get("attempt_bytes")
            .and_then(Value::as_u64)
            .is_some_and(|attempt| attempt > 0)
}

pub fn file_response_only_replayed_u32_tail(value: &Value, last_progress: u64) -> bool {
    last_progress > u64::from(u32::MAX)
        && value
            .get("progress_bytes")
            .and_then(Value::as_u64)
            .is_some_and(|progress| progress <= last_progress)
        && value
            .get("attempt_bytes")
            .and_then(Value::as_u64)
            .is_some_and(|attempt| attempt > 0)
}

// ── Automatic >4 GiB Verified Tail Chunk Completion ────────────────────

#[allow(clippy::too_many_arguments)]
async fn complete_u32_tail_via_verified_chunks(
    device_id: &str,
    is_upload: bool,
    local_path: &Path,
    remote_path: &str,
    file_pool: &FileSessionPool,
    terminal_pool: &TerminalSessionPool,
    cancel: &CancellationToken,
    progress_cb: Option<&ProgressCallback>,
) -> std::result::Result<u64, String> {
    // Query remote path entry first to know platform & verify existence
    let info = file_pool
        .list_path(
            device_id,
            if is_upload {
                format!("{remote_path}.download")
            } else {
                remote_path.to_owned()
            },
            true,
            cancel.clone(),
        )
        .await?;
    let windows = is_windows_platform(&info.platform);

    if !is_upload {
        let Some(remote_entry) = info.entry else {
            return Err("remote source file missing during >4GiB tail recovery".to_owned());
        };
        let download_path = PathBuf::from(format!("{}.download", local_path.display()));
        let digest_path = PathBuf::from(format!("{}.digest", local_path.display()));
        let digest_raw = std::fs::read_to_string(&digest_path)
            .map_err(|e| format!("cannot read {}: {e}", digest_path.display()))?;
        let local_digest: fs::FileDigest = serde_json::from_str(&digest_raw)
            .map_err(|e| format!("invalid {}: {e}", digest_path.display()))?;

        if remote_entry.size != local_digest.size
            || remote_entry.modified_unix_sec != local_digest.modified
        {
            return Err("remote source file changed during >4GiB download; refusing unsafe tail merge".to_owned());
        }

        let mut offset = std::fs::metadata(&download_path)
            .map_err(|e| format!("cannot stat {}: {e}", download_path.display()))?
            .len();
        let total_size = remote_entry.size;

        while offset < total_size {
            let chunk_len = (total_size - offset).min(CHUNK_FALLBACK_SIZE);
            let chunk_id = uuid::Uuid::new_v4().simple().to_string();
            let (slice_cmd, fixed_tmp) =
                build_remote_slice_command(windows, remote_path, offset, chunk_len, &chunk_id);
            let exec = terminal_pool
                .run_command(device_id, slice_cmd, 180, cancel.clone())
                .await?;
            if !exec.ok {
                return Err(format!("remote chunk slice failed: {}", exec.stderr));
            }
            let mut lines = exec.stdout.lines().map(str::trim).filter(|l| !l.is_empty());
            let remote_sha = lines
                .next()
                .ok_or_else(|| "remote slice command returned empty output".to_owned())?
                .to_ascii_lowercase();
            let remote_tmp = lines
                .next()
                .map(str::to_owned)
                .or(fixed_tmp)
                .ok_or_else(|| "remote slice command did not return temp path".to_owned())?;
            let local_chunk = PathBuf::from(format!("{}.chunk.{chunk_id}", local_path.display()));

            let pull_res = Box::pin(file_pool.transfer_with_resume(
                device_id,
                TransferJobSpec {
                    is_upload: false,
                    local_path: local_chunk.clone(),
                    remote_path: remote_tmp.clone(),
                    overwrite: true,
                    cancel: cancel.clone(),
                    progress_cb: None,
                },
                None,
            ))
            .await;

            // Always clean up remote temp chunk best-effort
            let cleanup_cmd = build_remote_delete_command(windows, &remote_tmp);
            let _ = terminal_pool
                .run_command(device_id, cleanup_cmd, 30, cancel.clone())
                .await;

            let pull_val = pull_res?;
            if pull_val.get("ok").and_then(Value::as_bool) != Some(true) {
                let _ = std::fs::remove_file(&local_chunk);
                return Err(format!("pulling tail chunk failed: {pull_val}"));
            }

            let dl_clone = download_path.clone();
            let lc_clone = local_chunk.clone();
            let expected_sha = remote_sha.clone();
            tokio::task::spawn_blocking(move || -> std::result::Result<(), String> {
                let (snap, local_sha) = file_fingerprint_sync(&lc_clone)?;
                if snap.size != chunk_len || local_sha != expected_sha {
                    let _ = std::fs::remove_file(&lc_clone);
                    return Err(format!(
                        "tail chunk SHA-256 mismatch at offset {offset}: expected {expected_sha}, got {local_sha}"
                    ));
                }
                let mut src = File::open(&lc_clone).map_err(|e| e.to_string())?;
                let mut dst = OpenOptions::new()
                    .write(true)
                    .open(&dl_clone)
                    .map_err(|e| e.to_string())?;
                dst.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
                std::io::copy(&mut src, &mut dst).map_err(|e| e.to_string())?;
                dst.sync_data().map_err(|e| e.to_string())?;
                let _ = std::fs::remove_file(&lc_clone);
                Ok(())
            })
            .await
            .map_err(|e| format!("chunk append worker panicked: {e}"))??;

            offset += chunk_len;
            if let Some(cb) = progress_cb {
                cb(offset, Some(total_size));
            }
        }

        let final_len = std::fs::metadata(&download_path)
            .map_err(|e| e.to_string())?
            .len();
        if final_len != total_size {
            return Err(format!(
                "merged download size mismatch: expected {total_size}, got {final_len}"
            ));
        }
        let _ = std::fs::remove_file(&digest_path);
        std::fs::rename(&download_path, local_path).map_err(|e| e.to_string())?;
        Ok(total_size)
    } else {
        let Some(remote_dl_entry) = info.entry else {
            return Err("remote partial .download file missing during >4GiB upload recovery".to_owned());
        };
        let total_size = std::fs::metadata(local_path)
            .map_err(|e| e.to_string())?
            .len();
        let mut offset = remote_dl_entry.size;
        if offset < u64::from(u32::MAX) || offset > total_size {
            return Err(format!("unexpected remote partial size {offset} for total {total_size}"));
        }

        while offset < total_size {
            let chunk_len = (total_size - offset).min(CHUNK_FALLBACK_SIZE);
            let chunk_id = uuid::Uuid::new_v4().simple().to_string();
            let src_path = local_path.to_path_buf();
            let local_chunk = std::env::temp_dir().join(format!("rs-up-chunk-{chunk_id}.part"));
            let lc_clone = local_chunk.clone();

            let chunk_sha = tokio::task::spawn_blocking(move || -> std::result::Result<String, String> {
                let mut src = File::open(&src_path).map_err(|e| e.to_string())?;
                src.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
                let mut dst = File::create(&lc_clone).map_err(|e| e.to_string())?;
                let mut hasher = Sha256::new();
                let mut rem = chunk_len;
                let mut buf = vec![0_u8; 256 * 1024];
                while rem > 0 {
                    let to_read = (rem as usize).min(buf.len());
                    let n = src.read(&mut buf[..to_read]).map_err(|e| e.to_string())?;
                    if n == 0 {
                        return Err("unexpected EOF while slicing local upload chunk".to_owned());
                    }
                    hasher.update(&buf[..n]);
                    dst.write_all(&buf[..n]).map_err(|e| e.to_string())?;
                    rem -= n as u64;
                }
                dst.sync_data().map_err(|e| e.to_string())?;
                Ok(format!("{:x}", hasher.finalize()))
            })
            .await
            .map_err(|e| format!("local slice worker panicked: {e}"))??;

            let remote_chunk_tmp = format!("{remote_path}.rschunk.{chunk_id}");
            let push_res = Box::pin(file_pool.transfer_with_resume(
                device_id,
                TransferJobSpec {
                    is_upload: true,
                    local_path: local_chunk.clone(),
                    remote_path: remote_chunk_tmp.clone(),
                    overwrite: true,
                    cancel: cancel.clone(),
                    progress_cb: None,
                },
                None,
            ))
            .await;
            let _ = std::fs::remove_file(&local_chunk);

            let push_val = push_res?;
            if push_val.get("ok").and_then(Value::as_bool) != Some(true) {
                let _ = terminal_pool
                    .run_command(
                        device_id,
                        build_remote_delete_command(windows, &remote_chunk_tmp),
                        30,
                        cancel.clone(),
                    )
                    .await;
                return Err(format!("uploading tail chunk failed: {push_val}"));
            }

            let merge_cmd = build_remote_verify_and_merge_command(
                windows,
                &remote_chunk_tmp,
                &format!("{remote_path}.download"),
                offset,
                chunk_len,
                &chunk_sha,
            );
            let exec = terminal_pool
                .run_command(device_id, merge_cmd, 180, cancel.clone())
                .await?;
            if !exec.ok {
                return Err(format!("remote tail chunk merge failed: {}", exec.stderr));
            }

            offset += chunk_len;
            if let Some(cb) = progress_cb {
                cb(offset, Some(total_size));
            }
        }

        let finalize_cmd = build_remote_finalize_upload_command(windows, remote_path, total_size);
        let fin = terminal_pool
            .run_command(device_id, finalize_cmd, 60, cancel.clone())
            .await?;
        if !fin.ok {
            return Err(format!("remote upload finalization failed: {}", fin.stderr));
        }
        Ok(total_size)
    }
}

fn ps_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn build_remote_slice_command(
    windows: bool,
    remote_path: &str,
    offset: u64,
    length: u64,
    chunk_id: &str,
) -> (String, Option<String>) {
    if windows {
        let src_q = ps_single_quote(remote_path);
        let cmd = format!(
            "$t=Join-Path ([IO.Path]::GetTempPath()) 'rs-dl-{chunk_id}.part'; \
             $in=[IO.File]::OpenRead({src_q}); try {{ \
             [void]$in.Seek({offset}L,[IO.SeekOrigin]::Begin); \
             $out=[IO.File]::Create($t); try {{ \
               $buf=New-Object byte[] 262144; $rem={length}L; \
               while ($rem -gt 0) {{ $r=$in.Read($buf,0,[int][Math]::Min($buf.Length,$rem)); if ($r -le 0) {{ throw 'EOF' }}; $out.Write($buf,0,$r); $rem-=$r }} \
             }} finally {{ $out.Dispose() }} \
             }} finally {{ $in.Dispose() }}; \
             [Console]::Out.WriteLine((Get-FileHash -Algorithm SHA256 -LiteralPath $t).Hash.ToLowerInvariant()); \
             [Console]::Out.WriteLine($t)"
        );
        (cmd, None)
    } else {
        let tmp = format!("/tmp/rs-dl-{chunk_id}.part");
        let src_q = posix_single_quote(remote_path);
        let tmp_q = posix_single_quote(&tmp);
        let start_1based = offset + 1;
        let cmd = format!(
            "set -e; tail -c +{start_1based} {src_q} | head -c {length} > {tmp_q}; \
             (shasum -a 256 {tmp_q} 2>/dev/null || sha256sum {tmp_q}) | awk '{{print tolower($1)}}'"
        );
        (cmd, Some(tmp))
    }
}

fn build_remote_delete_command(windows: bool, remote_tmp: &str) -> String {
    if windows {
        format!(
            "Remove-Item -LiteralPath {} -Force -ErrorAction SilentlyContinue",
            ps_single_quote(remote_tmp)
        )
    } else {
        format!("rm -f {}", posix_single_quote(remote_tmp))
    }
}

fn build_remote_verify_and_merge_command(
    windows: bool,
    chunk_path: &str,
    download_path: &str,
    offset: u64,
    length: u64,
    expected_sha: &str,
) -> String {
    if windows {
        let cp = ps_single_quote(chunk_path);
        let dp = ps_single_quote(download_path);
        format!(
            "try {{ \
               $it=Get-Item -LiteralPath {cp}; if ($it.Length -ne {length}L) {{ throw 'chunk size mismatch' }}; \
               $h=(Get-FileHash -Algorithm SHA256 -LiteralPath {cp}).Hash.ToLowerInvariant(); \
               if ($h -ne '{expected_sha}') {{ throw \"sha mismatch: $h\" }}; \
               $in=[IO.File]::OpenRead({cp}); try {{ \
                 $out=[IO.File]::Open({dp},[IO.FileMode]::Open,[IO.FileAccess]::Write); try {{ \
                   [void]$out.Seek({offset}L,[IO.SeekOrigin]::Begin); $in.CopyTo($out); $out.Flush($true) \
                 }} finally {{ $out.Dispose() }} \
               }} finally {{ $in.Dispose() }} \
             }} finally {{ Remove-Item -LiteralPath {cp} -Force -ErrorAction SilentlyContinue }}"
        )
    } else {
        let cp = posix_single_quote(chunk_path);
        let dp = posix_single_quote(download_path);
        format!(
            "set -e; trap 'rm -f {cp}' EXIT; \
             __sz=$(wc -c < {cp} | tr -d ' '); [ \"$__sz\" = '{length}' ]; \
             __sh=$((shasum -a 256 {cp} 2>/dev/null || sha256sum {cp}) | awk '{{print tolower($1)}}'); \
             [ \"$__sh\" = '{expected_sha}' ]; \
             dd if={cp} of={dp} bs=1048576 seek={offset} oflag=seek_bytes conv=notrunc 2>/dev/null || \
             python3 -c 'import sys; c,d,o=sys.argv[1],sys.argv[2],int(sys.argv[3]); f=open(d,\"r+b\"); f.seek(o); f.write(open(c,\"rb\").read()); f.close()' {cp} {dp} {offset}"
        )
    }
}

fn build_remote_finalize_upload_command(windows: bool, remote_path: &str, total_size: u64) -> String {
    let dl = format!("{remote_path}.download");
    let dg = format!("{remote_path}.digest");
    if windows {
        let dl_q = ps_single_quote(&dl);
        let dg_q = ps_single_quote(&dg);
        let dst_q = ps_single_quote(remote_path);
        format!(
            "$it=Get-Item -LiteralPath {dl_q}; if ($it.Length -ne {total_size}L) {{ throw 'final size mismatch' }}; \
             Remove-Item -LiteralPath {dg_q} -Force -ErrorAction SilentlyContinue; \
             Move-Item -LiteralPath {dl_q} -Destination {dst_q} -Force"
        )
    } else {
        let dl_q = posix_single_quote(&dl);
        let dg_q = posix_single_quote(&dg);
        let dst_q = posix_single_quote(remote_path);
        format!(
            "set -e; __sz=$(wc -c < {dl_q} | tr -d ' '); [ \"$__sz\" = '{total_size}' ]; \
             rm -f {dg_q}; mv -f {dl_q} {dst_q}"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_posix_and_windows_remote_paths() {
        assert_eq!(
            split_remote_parent_and_name("/var/log/syslog"),
            Some(("/var/log".to_owned(), "syslog".to_owned()))
        );
        assert_eq!(
            split_remote_parent_and_name("/file.txt"),
            Some(("/".to_owned(), "file.txt".to_owned()))
        );
        assert_eq!(
            split_remote_parent_and_name("C:\\Users\\Admin\\report.zip"),
            Some(("C:\\Users\\Admin".to_owned(), "report.zip".to_owned()))
        );
        assert_eq!(
            split_remote_parent_and_name("C:\\boot.ini"),
            Some(("C:\\".to_owned(), "boot.ini".to_owned()))
        );
        assert_eq!(split_remote_parent_and_name("/"), None);
        assert_eq!(split_remote_parent_and_name("C:\\"), None);
    }

    #[test]
    fn resume_offset_caps_files_larger_than_four_gib() {
        let five_gib = 5 * 1024 * 1024 * 1024;
        assert_eq!(protocol_resume_offset(five_gib, five_gib).unwrap(), u32::MAX);
        assert!(protocol_resume_offset(five_gib + 1, five_gib).is_err());
    }

    #[test]
    fn resumes_only_confirmed_disconnect_with_partial_data() {
        assert!(file_response_can_resume(&json!({
            "stage": "session_disconnected",
            "resume_supported": true,
            "partial_preserved": true,
            "progress_bytes": 42
        })));
        assert!(!file_response_can_resume(&json!({
            "stage": "transfer_failed",
            "resume_supported": true,
            "partial_preserved": true
        })));
    }

    #[test]
    fn attempt_bytes_prove_progress_beyond_u32_resume_offset() {
        let previous_size = u64::from(u32::MAX) + 1024;
        let response = json!({
            "progress_bytes": previous_size,
            "attempt_bytes": 512
        });
        assert!(file_response_made_progress(&response, previous_size));
        assert!(file_response_only_replayed_u32_tail(&response, previous_size));
    }
}
