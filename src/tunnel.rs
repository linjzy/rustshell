use crate::{
    config::{ConnectionConfig, McpConfigProvider},
    net::{connect_and_authenticate, ServiceTarget},
};
use anyhow::{bail, Context, Result};
use hbb_common::{log, Stream};
use serde::Serialize;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Mutex, RwLock},
};
use tokio_util::sync::CancellationToken;

pub const DEFAULT_TUNNEL_IDLE_TIMEOUT_SECONDS: u64 = 1800;
pub const MAX_TUNNEL_IDLE_TIMEOUT_SECONDS: u64 = 86_400;

#[derive(Clone, Debug, Serialize)]
pub struct TunnelSnapshot {
    pub tunnel_id: String,
    pub device_id: String,
    pub hostname: String,
    pub platform: String,
    pub local_bind: String,
    pub local_port: u16,
    pub remote_host: String,
    pub remote_port: u16,
    pub active_connections: u64,
    pub total_connections: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub created_at_unix_ms: u128,
    pub idle_seconds: u64,
    pub idle_timeout_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

struct TunnelMetrics {
    active_connections: AtomicU64,
    total_connections: AtomicU64,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    last_activity: Mutex<Instant>,
    last_error: RwLock<Option<String>>,
}

impl TunnelMetrics {
    fn new() -> Self {
        Self {
            active_connections: AtomicU64::new(0),
            total_connections: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            last_activity: Mutex::new(Instant::now()),
            last_error: RwLock::new(None),
        }
    }

    async fn touch(&self) {
        *self.last_activity.lock().await = Instant::now();
    }
}

struct ManagedTunnel {
    tunnel_id: String,
    device_id: String,
    hostname: String,
    platform: String,
    local_addr: SocketAddr,
    remote_host: String,
    remote_port: u16,
    created_at_unix_ms: u128,
    idle_timeout: Duration,
    metrics: Arc<TunnelMetrics>,
    cancel: CancellationToken,
}

impl ManagedTunnel {
    async fn snapshot(&self) -> TunnelSnapshot {
        let idle_seconds = if self.metrics.active_connections.load(Ordering::Relaxed) > 0 {
            0
        } else {
            self.metrics.last_activity.lock().await.elapsed().as_secs()
        };
        let last_error = self.metrics.last_error.read().await.clone();
        TunnelSnapshot {
            tunnel_id: self.tunnel_id.clone(),
            device_id: self.device_id.clone(),
            hostname: self.hostname.clone(),
            platform: self.platform.clone(),
            local_bind: self.local_addr.to_string(),
            local_port: self.local_addr.port(),
            remote_host: self.remote_host.clone(),
            remote_port: self.remote_port,
            active_connections: self.metrics.active_connections.load(Ordering::Relaxed),
            total_connections: self.metrics.total_connections.load(Ordering::Relaxed),
            tx_bytes: self.metrics.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.metrics.rx_bytes.load(Ordering::Relaxed),
            created_at_unix_ms: self.created_at_unix_ms,
            idle_seconds,
            idle_timeout_seconds: self.idle_timeout.as_secs(),
            last_error,
        }
    }
}

#[derive(Clone)]
pub struct TunnelManager {
    config: McpConfigProvider,
    next_id: Arc<AtomicU64>,
    tunnels: Arc<Mutex<HashMap<String, Arc<ManagedTunnel>>>>,
}

impl TunnelManager {
    pub fn new(config: McpConfigProvider) -> Self {
        Self {
            config,
            next_id: Arc::new(AtomicU64::new(1)),
            tunnels: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn open_tunnel(
        &self,
        device_id: &str,
        bind_host: &str,
        local_port: u16,
        remote_host: String,
        remote_port: u16,
        idle_timeout_seconds: u64,
    ) -> Result<TunnelSnapshot, String> {
        validate_tunnel_params(bind_host, &remote_host, remote_port, idle_timeout_seconds)?;

        let cfg = self
            .config
            .resolve_device_config(device_id)
            .await
            .map_err(|e| format!("{e:#}"))?;

        let listener = TcpListener::bind((bind_host, local_port))
            .await
            .map_err(|e| format!("failed to bind local TCP listener {bind_host}:{local_port}: {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("failed to inspect local listener address: {e}"))?;

        // Preflight authenticate against the remote device & target host:port so invalid
        // credentials, offline peers, or disabled tunnel permissions fail immediately.
        let preflight = connect_and_authenticate(
            device_id,
            &cfg,
            ServiceTarget::PortForward {
                host: remote_host.clone(),
                port: i32::from(remote_port),
            },
        )
        .await
        .map_err(|e| format!("{e:#}"))?;

        let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
        let tunnel_id = format!("tun_{seq}");
        let hostname = preflight.peer.hostname.clone();
        let platform = preflight.peer.platform.clone();
        // Close the preflight probe immediately so every accepted local TCP client gets a
        // fresh, non-stale remote TCP connection regardless of LLM turn think time.
        drop(preflight);
        let idle_timeout = Duration::from_secs(idle_timeout_seconds);
        let metrics = Arc::new(TunnelMetrics::new());
        let cancel = CancellationToken::new();

        let managed = Arc::new(ManagedTunnel {
            tunnel_id: tunnel_id.clone(),
            device_id: device_id.to_owned(),
            hostname,
            platform,
            local_addr,
            remote_host: remote_host.clone(),
            remote_port,
            created_at_unix_ms: unix_time_millis(),
            idle_timeout,
            metrics: Arc::clone(&metrics),
            cancel: cancel.clone(),
        });

        self.tunnels
            .lock()
            .await
            .insert(tunnel_id.clone(), Arc::clone(&managed));

        let registry = Arc::clone(&self.tunnels);
        let dev_id = device_id.to_owned();
        let tid_for_task = tunnel_id.clone();
        tokio::spawn(async move {
            run_tunnel_accept_loop(
                listener,
                dev_id,
                cfg,
                remote_host,
                remote_port,
                idle_timeout,
                metrics,
                cancel,
            )
            .await;
            registry.lock().await.remove(&tid_for_task);
        });

        Ok(managed.snapshot().await)
    }

    pub async fn list_tunnels(&self, device_filter: Option<&str>) -> Vec<TunnelSnapshot> {
        let entries: Vec<Arc<ManagedTunnel>> = {
            let map = self.tunnels.lock().await;
            map.values()
                .filter(|t| device_filter.is_none_or(|d| t.device_id == d))
                .cloned()
                .collect()
        };
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            out.push(entry.snapshot().await);
        }
        out.sort_by(|a, b| a.tunnel_id.cmp(&b.tunnel_id));
        out
    }

    pub async fn close_tunnel(&self, tunnel_id: &str) -> Option<TunnelSnapshot> {
        let removed = self.tunnels.lock().await.remove(tunnel_id)?;
        removed.cancel.cancel();
        Some(removed.snapshot().await)
    }

    pub async fn close_matching(&self, device_filter: Option<&str>) -> Vec<TunnelSnapshot> {
        let removed: Vec<Arc<ManagedTunnel>> = {
            let mut map = self.tunnels.lock().await;
            let keys: Vec<String> = map
                .iter()
                .filter(|(_, t)| device_filter.is_none_or(|d| t.device_id == d))
                .map(|(k, _)| k.clone())
                .collect();
            keys.into_iter()
                .filter_map(|k| map.remove(&k))
                .collect()
        };
        let mut snapshots = Vec::with_capacity(removed.len());
        for entry in removed {
            entry.cancel.cancel();
            snapshots.push(entry.snapshot().await);
        }
        snapshots.sort_by(|a, b| a.tunnel_id.cmp(&b.tunnel_id));
        snapshots
    }
}

pub fn validate_tunnel_params(
    bind_host: &str,
    remote_host: &str,
    remote_port: u16,
    idle_timeout_seconds: u64,
) -> std::result::Result<(), String> {
    if bind_host.trim().is_empty() {
        return Err("bind_host cannot be empty".to_owned());
    }
    if remote_host.trim().is_empty() {
        return Err("remote_host cannot be empty".to_owned());
    }
    if remote_port == 0 {
        return Err("remote_port must be between 1 and 65535".to_owned());
    }
    if !(10..=MAX_TUNNEL_IDLE_TIMEOUT_SECONDS).contains(&idle_timeout_seconds) {
        return Err(format!(
            "idle_timeout_seconds must be between 10 and {MAX_TUNNEL_IDLE_TIMEOUT_SECONDS}"
        ));
    }
    Ok(())
}

/// Foreground CLI port-forward loop (`rustshell tunnel`).
pub async fn run_cli_tunnel(
    device_id: String,
    cfg: ConnectionConfig,
    bind_host: String,
    local_port: u16,
    remote_host: String,
    remote_port: u16,
) -> Result<()> {
    if remote_port == 0 {
        bail!("remote_port must be between 1 and 65535");
    }
    let listener = TcpListener::bind((bind_host.as_str(), local_port))
        .await
        .with_context(|| format!("Failed to bind {bind_host}:{local_port}"))?;
    let bound = listener.local_addr()?;

    let preflight = connect_and_authenticate(
        &device_id,
        &cfg,
        ServiceTarget::PortForward {
            host: remote_host.clone(),
            port: i32::from(remote_port),
        },
    )
    .await?;

    eprintln!(
        "RustShell tunnel listening on {} -> {}:{} on {} ({})",
        bound, remote_host, remote_port, preflight.peer.hostname, device_id
    );
    drop(preflight);

    let metrics = Arc::new(TunnelMetrics::new());
    let cancel = CancellationToken::new();
    let cancel_on_ctrl_c = cancel.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            cancel_on_ctrl_c.cancel();
        }
    });

    run_tunnel_accept_loop(
        listener,
        device_id,
        cfg,
        remote_host,
        remote_port,
        Duration::from_secs(MAX_TUNNEL_IDLE_TIMEOUT_SECONDS),
        metrics,
        cancel,
    )
    .await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_tunnel_accept_loop(
    listener: TcpListener,
    device_id: String,
    cfg: ConnectionConfig,
    remote_host: String,
    remote_port: u16,
    idle_timeout: Duration,
    metrics: Arc<TunnelMetrics>,
    cancel: CancellationToken,
) {
    let mut idle_check = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                break;
            }
            _ = idle_check.tick() => {
                if metrics.active_connections.load(Ordering::Relaxed) == 0
                    && metrics.last_activity.lock().await.elapsed() >= idle_timeout
                {
                    log::info!("Retiring idle tunnel to {device_id} ({remote_host}:{remote_port})");
                    cancel.cancel();
                    break;
                }
            }
            accepted = listener.accept() => {
                let (tcp_stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        *metrics.last_error.write().await = Some(format!("accept error: {err}"));
                        continue;
                    }
                };
                let _ = tcp_stream.set_nodelay(true);
                metrics.touch().await;
                metrics.active_connections.fetch_add(1, Ordering::Relaxed);
                metrics.total_connections.fetch_add(1, Ordering::Relaxed);

                let dev = device_id.clone();
                let cfg_clone = cfg.clone();
                let rhost = remote_host.clone();
                let metrics_clone = Arc::clone(&metrics);
                let child_cancel = cancel.clone();

                tokio::spawn(async move {
                    let res = handle_single_forwarded_socket(
                        tcp_stream,
                        &dev,
                        &cfg_clone,
                        &rhost,
                        remote_port,
                        &metrics_clone,
                        &child_cancel,
                    )
                    .await;
                    if let Err(err) = res {
                        log::debug!("Tunnel connection from {peer_addr} ended with error: {err:#}");
                        *metrics_clone.last_error.write().await = Some(format!("{err:#}"));
                    }
                    metrics_clone.touch().await;
                    metrics_clone.active_connections.fetch_sub(1, Ordering::Relaxed);
                });
            }
        }
    }
}

async fn handle_single_forwarded_socket(
    tcp_stream: TcpStream,
    device_id: &str,
    cfg: &ConnectionConfig,
    remote_host: &str,
    remote_port: u16,
    metrics: &TunnelMetrics,
    cancel: &CancellationToken,
) -> Result<()> {
    let mut session = connect_and_authenticate(
        device_id,
        cfg,
        ServiceTarget::PortForward {
            host: remote_host.to_owned(),
            port: i32::from(remote_port),
        },
    )
    .await?;

    session.stream.set_raw();
    pump_raw_forward(tcp_stream, session.stream, metrics, cancel).await
}

const HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

async fn pump_raw_forward(
    local_tcp: TcpStream,
    mut remote_stream: Stream,
    metrics: &TunnelMetrics,
    cancel: &CancellationToken,
) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (mut local_read, mut local_write) = local_tcp.into_split();
    let mut read_buf = vec![0_u8; 64 * 1024];
    let mut local_eof = false;
    let mut drain_deadline: Option<tokio::time::Instant> = None;

    loop {
        let wait_drain = async {
            match drain_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = wait_drain => break,
            read_res = local_read.read(&mut read_buf), if !local_eof => {
                match read_res {
                    Ok(0) => {
                        local_eof = true;
                        drain_deadline = Some(tokio::time::Instant::now() + HALF_CLOSE_DRAIN_TIMEOUT);
                    }
                    Ok(n) => {
                        let chunk = hbb_common::bytes::Bytes::copy_from_slice(&read_buf[..n]);
                        remote_stream.send_bytes(chunk).await?;
                        metrics.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Err(_) => break,
                }
            }
            remote_in = remote_stream.next() => {
                match remote_in {
                    Some(Ok(bytes)) if !bytes.is_empty() => {
                        let len = bytes.len() as u64;
                        if local_write.write_all(&bytes).await.is_err() {
                            break;
                        }
                        metrics.rx_bytes.fetch_add(len, Ordering::Relaxed);
                        if local_eof {
                            drain_deadline = Some(tokio::time::Instant::now() + HALF_CLOSE_DRAIN_TIMEOUT);
                        }
                    }
                    _ => {
                        let _ = local_write.shutdown().await;
                        break;
                    }
                }
            }
        }
    }
    Ok(())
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
    use hbb_common::tcp::FramedStream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn tunnel_param_validation_rejects_invalid_ports_and_timeouts() {
        assert!(validate_tunnel_params("127.0.0.1", "127.0.0.1", 8080, 300).is_ok());
        assert!(validate_tunnel_params("", "127.0.0.1", 8080, 300).is_err());
        assert!(validate_tunnel_params("127.0.0.1", "", 8080, 300).is_err());
        assert!(validate_tunnel_params("127.0.0.1", "127.0.0.1", 0, 300).is_err());
        assert!(validate_tunnel_params("127.0.0.1", "127.0.0.1", 8080, 5).is_err());
    }

    #[tokio::test]
    async fn raw_forward_pumps_bidirectional_traffic_and_counts_bytes() {
        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener_a.local_addr().unwrap();

        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap();

        let echo_server = tokio::spawn(async move {
            let (server_raw, _) = listener_b.accept().await.unwrap();
            let mut framed_peer = Stream::Tcp(FramedStream::from(server_raw, addr_b));
            framed_peer.set_raw();
            if let Some(Ok(data)) = framed_peer.next().await {
                let mut reply = b"echo:".to_vec();
                reply.extend_from_slice(&data);
                framed_peer.send_bytes(reply.into()).await.unwrap();
            }
        });

        let client_future = TcpStream::connect(addr_a);
        let accept_future = listener_a.accept();
        let (local_client, accepted_res) = tokio::join!(client_future, accept_future);
        let mut local_client = local_client.unwrap();
        let (accepted_local, _) = accepted_res.unwrap();

        let remote_conn = TcpStream::connect(addr_b).await.unwrap();
        let mut remote_stream = Stream::Tcp(FramedStream::from(remote_conn, addr_b));
        remote_stream.set_raw();

        let metrics = Arc::new(TunnelMetrics::new());
        let cancel = CancellationToken::new();
        let metrics_bg = Arc::clone(&metrics);
        let cancel_bg = cancel.clone();
        let pump_task = tokio::spawn(async move {
            pump_raw_forward(accepted_local, remote_stream, &metrics_bg, &cancel_bg)
                .await
                .unwrap();
        });

        local_client.write_all(b"ping").await.unwrap();
        let mut buf = [0_u8; 9];
        local_client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"echo:ping");

        cancel.cancel();
        let _ = pump_task.await;
        let _ = echo_server.await;

        assert_eq!(metrics.tx_bytes.load(Ordering::Relaxed), 4);
        assert_eq!(metrics.rx_bytes.load(Ordering::Relaxed), 9);
    }

    #[tokio::test]
    async fn raw_forward_delivers_delayed_remote_reply_after_local_half_close() {
        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener_a.local_addr().unwrap();

        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap();

        let echo_server = tokio::spawn(async move {
            let (server_raw, _) = listener_b.accept().await.unwrap();
            let mut framed_peer = Stream::Tcp(FramedStream::from(server_raw, addr_b));
            framed_peer.set_raw();
            if let Some(Ok(data)) = framed_peer.next().await {
                tokio::time::sleep(Duration::from_millis(40)).await;
                let mut reply = b"delayed:".to_vec();
                reply.extend_from_slice(&data);
                framed_peer.send_bytes(reply.into()).await.unwrap();
            }
        });

        let (local_client, accepted_res) =
            tokio::join!(TcpStream::connect(addr_a), listener_a.accept());
        let mut local_client = local_client.unwrap();
        let (accepted_local, _) = accepted_res.unwrap();

        let remote_conn = TcpStream::connect(addr_b).await.unwrap();
        let mut remote_stream = Stream::Tcp(FramedStream::from(remote_conn, addr_b));
        remote_stream.set_raw();

        let metrics = Arc::new(TunnelMetrics::new());
        let cancel = CancellationToken::new();
        let metrics_bg = Arc::clone(&metrics);
        let cancel_bg = cancel.clone();
        let pump_task = tokio::spawn(async move {
            pump_raw_forward(accepted_local, remote_stream, &metrics_bg, &cancel_bg)
                .await
                .unwrap();
        });

        local_client.write_all(b"half_close_req").await.unwrap();
        local_client.shutdown().await.unwrap();

        let mut received = Vec::new();
        local_client.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"delayed:half_close_req");

        let _ = pump_task.await;
        let _ = echo_server.await;
        assert_eq!(metrics.tx_bytes.load(Ordering::Relaxed), 14);
        assert_eq!(metrics.rx_bytes.load(Ordering::Relaxed), 22);
    }
}
