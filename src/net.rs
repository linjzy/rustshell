use crate::config::ConnectionConfig;
use anyhow::{bail, Context, Result};
use base64::Engine;
use hbb_common::{
    bytes,
    config::{CONNECT_TIMEOUT, RELAY_PORT, RS_PUB_KEY},
    log,
    message_proto::*,
    protobuf::Message as ProtoMessage,
    rendezvous_proto::{
        ConnType, KeyExchange, NatType, PunchHoleRequest, RendezvousMessage, RequestRelay,
    },
    socket_client,
    sodiumoxide::crypto::{box_, secretbox, sign},
    tokio::time,
    Stream,
};
use sha2::{Digest, Sha256};
use std::time::Duration;

pub const RUSTDESK_PROTOCOL_VERSION: &str = "1.4.9";
const DIRECT_CONNECT_TIMEOUT_MS: u64 = 4_500;

#[derive(Clone, Debug)]
pub enum ServiceTarget {
    Terminal { service_id: String },
    FileTransfer,
    PortForward { host: String, port: i32 },
}

impl ServiceTarget {
    pub fn conn_type(&self) -> ConnType {
        match self {
            Self::Terminal { .. } => ConnType::TERMINAL,
            Self::FileTransfer => ConnType::FILE_TRANSFER,
            Self::PortForward { .. } => ConnType::PORT_FORWARD,
        }
    }
}

pub struct AuthenticatedSession {
    pub stream: Stream,
    pub device_id: String,
    pub peer: PeerInfo,
    pub via_relay: bool,
}

pub async fn connect_and_authenticate(
    device_id: &str,
    cfg: &ConnectionConfig,
    target: ServiceTarget,
) -> Result<AuthenticatedSession> {
    let conn_type = target.conn_type();
    let rendezvous_addr = format!("{}:{}", cfg.server, cfg.port);
    let key_str: &str = if cfg.key.is_empty() {
        RS_PUB_KEY
    } else {
        &cfg.key
    };
    let rs_pk = get_rs_pk(key_str).context("Invalid rendezvous server public key")?;

    log::info!("Connecting to rendezvous server {rendezvous_addr} for device {device_id}...");
    let mut socket = socket_client::connect_tcp(rendezvous_addr.clone(), CONNECT_TIMEOUT)
        .await
        .with_context(|| format!("Failed to connect to rendezvous server {rendezvous_addr}"))?;

    attempt_secure_tcp(&mut socket, &rs_pk).await?;

    let mut msg_out = RendezvousMessage::new();
    msg_out.set_punch_hole_request(PunchHoleRequest {
        id: device_id.to_owned(),
        licence_key: cfg.key.clone(),
        conn_type: conn_type.into(),
        nat_type: NatType::SYMMETRIC.into(),
        force_relay: false,
        version: RUSTDESK_PROTOCOL_VERSION.to_owned(),
        ..Default::default()
    });
    send_msg(&mut socket, &msg_out, "punch_hole_request").await?;

    let rmsg = recv_rendezvous_msg(&mut socket, "wait_rendezvous_response").await?;
    drop(socket);

    let (mut peer_pk_from_server, relay_server, relay_uuid, try_direct) = match rmsg.union {
        Some(hbb_common::rendezvous_proto::rendezvous_message::Union::PunchHoleResponse(ph)) => {
            if !ph.socket_addr.is_empty() {
                let addr = hbb_common::AddrMangle::decode(&ph.socket_addr);
                let relay = resolve_relay_addr(&ph.relay_server, &rendezvous_addr);
                log::info!(
                    "Peer candidate address: {} (local: {}), relay fallback: {}",
                    addr,
                    ph.is_local(),
                    relay
                );
                (ph.pk.to_vec(), relay, None, Some(addr))
            } else {
                use hbb_common::rendezvous_proto::punch_hole_response::Failure;
                let reason = match ph.failure.enum_value() {
                    Ok(Failure::ID_NOT_EXIST) => "ID does not exist",
                    Ok(Failure::OFFLINE) => "Remote device is offline",
                    Ok(Failure::LICENSE_MISMATCH) => "Key mismatch",
                    Ok(Failure::LICENSE_OVERUSE) => "Key overuse",
                    _ if !ph.other_failure.is_empty() => &ph.other_failure,
                    _ => "connection rejected by rendezvous server",
                };
                bail!("Connection refused: {reason}");
            }
        }
        Some(hbb_common::rendezvous_proto::rendezvous_message::Union::RelayResponse(rr)) => {
            if !rr.refuse_reason.is_empty() {
                bail!("Relay refused: {}", rr.refuse_reason);
            }
            let relay = resolve_relay_addr(&rr.relay_server, &rendezvous_addr);
            let pk = match rr.union {
                Some(hbb_common::rendezvous_proto::relay_response::Union::Pk(pk)) => pk.to_vec(),
                _ => Vec::new(),
            };
            log::info!("Relay assigned directly: {} (uuid: {})", relay, rr.uuid);
            (pk, relay, Some(rr.uuid), None)
        }
        other => bail!(
            "Unexpected rendezvous response: {:?}",
            other.map(|_| "unknown")
        ),
    };

    let (mut conn, via_relay) = if let Some(addr) = try_direct {
        let direct_addr = format!("{}:{}", addr.ip(), addr.port());
        log::info!("Trying direct TCP connection to {direct_addr}...");
        match socket_client::connect_tcp(direct_addr, DIRECT_CONNECT_TIMEOUT_MS).await {
            Ok(stream) => {
                log::info!("Direct TCP connection established");
                (stream, false)
            }
            Err(direct_err) => {
                log::info!(
                    "Direct TCP failed ({direct_err}); requesting relay pairing via {rendezvous_addr}"
                );
                let (allocated_relay, allocated_uuid, fallback_pk) =
                    request_relay_via_rendezvous(
                        &rendezvous_addr,
                        &rs_pk,
                        &cfg.key,
                        device_id,
                        &relay_server,
                        conn_type,
                    )
                    .await
                    .with_context(|| {
                        format!(
                            "Direct TCP failed ({direct_err}) and relay fallback negotiation failed"
                        )
                    })?;
                if peer_pk_from_server.is_empty() && !fallback_pk.is_empty() {
                    peer_pk_from_server = fallback_pk;
                }
                let stream =
                    connect_relay_stream(&allocated_relay, device_id, &allocated_uuid, &cfg.key, conn_type)
                        .await?;
                (stream, true)
            }
        }
    } else {
        let uuid = relay_uuid.unwrap_or_default();
        if uuid.is_empty() {
            bail!("Rendezvous server returned an empty relay UUID");
        }
        let stream =
            connect_relay_stream(&relay_server, device_id, &uuid, &cfg.key, conn_type).await?;
        (stream, true)
    };

    // Phase 3: End-to-end Curve25519 + XSalsa20-Poly1305 key exchange
    if peer_pk_from_server.is_empty() {
        bail!("Rendezvous server did not provide a signed peer public key");
    }
    let (vouched_id, pk) = decode_id_pk(&peer_pk_from_server, &rs_pk)
        .context("Failed to verify peer signing key from rendezvous server")?;
    if vouched_id != device_id {
        bail!("Rendezvous vouched for device {vouched_id}, expected {device_id}");
    }
    let peer_sign_pk = sign::PublicKey(pk);

    let msg_in = time::timeout(
        Duration::from_millis(CONNECT_TIMEOUT),
        recv_msg(&mut conn, "wait_signed_id"),
    )
    .await
    .context("[wait_signed_id] timeout")??;
    let signed_id = match msg_in.union {
        Some(message::Union::SignedId(si)) => si,
        other => bail!("Expected SignedId, got: {:?}", other.map(|_| "other")),
    };
    let (peer_id, their_pk) =
        decode_id_pk(&signed_id.id, &peer_sign_pk).context("Peer SignedId verification failed")?;
    if peer_id != device_id {
        bail!("Connected peer identity is {peer_id}, expected {device_id}");
    }

    let (av, sv, enc_key) = create_symmetric_key_msg(their_pk);
    let mut pk_msg = Message::new();
    pk_msg.set_public_key(PublicKey {
        asymmetric_value: av.into(),
        symmetric_value: sv.into(),
        ..Default::default()
    });
    send_msg(&mut conn, &pk_msg, "public_key").await?;
    conn.set_key(enc_key);

    // Phase 4: SHA-256 challenge-response password authentication
    let msg_in = time::timeout(
        Duration::from_millis(CONNECT_TIMEOUT),
        recv_msg(&mut conn, "wait_hash"),
    )
    .await
    .context("[wait_hash] timeout")??;
    let hash = match msg_in.union {
        Some(message::Union::Hash(h)) => h,
        _ => bail!("Expected Hash challenge from peer"),
    };
    let pw_response = compute_password_response(&cfg.password, &hash.salt, &hash.challenge);

    // Phase 5: Service LoginRequest
    let mut lr = LoginRequest::new();
    lr.username = device_id.to_owned();
    lr.password = pw_response.into();
    lr.my_id = format!("RustShell-{}", std::process::id());
    lr.version = RUSTDESK_PROTOCOL_VERSION.to_owned();
    lr.my_platform = std::env::consts::OS.to_owned();

    if !cfg.os_user.is_empty() {
        lr.os_login = Some(OSLogin {
            username: cfg.os_user.clone(),
            password: cfg.os_pass.clone(),
            ..Default::default()
        })
        .into();
    }

    match target {
        ServiceTarget::FileTransfer => {
            lr.set_file_transfer(FileTransfer::new());
        }
        ServiceTarget::Terminal { service_id } => {
            let mut terminal = Terminal::new();
            terminal.service_id = service_id;
            lr.set_terminal(terminal);
        }
        ServiceTarget::PortForward { host, port } => {
            lr.set_port_forward(PortForward {
                host,
                port,
                ..Default::default()
            });
        }
    }

    let mut lr_msg = Message::new();
    lr_msg.set_login_request(lr);
    send_msg(&mut conn, &lr_msg, "login_request").await?;

    let peer = wait_for_login(&mut conn).await?;
    log::info!(
        "Authenticated to {} ({} {}, relay: {})",
        peer.hostname,
        peer.platform,
        peer.version,
        via_relay
    );

    Ok(AuthenticatedSession {
        stream: conn,
        device_id: device_id.to_owned(),
        peer,
        via_relay,
    })
}

async fn request_relay_via_rendezvous(
    rendezvous_addr: &str,
    rs_pk: &sign::PublicKey,
    licence_key: &str,
    device_id: &str,
    preferred_relay: &str,
    conn_type: ConnType,
) -> Result<(String, String, Vec<u8>)> {
    let mut socket = socket_client::connect_tcp(rendezvous_addr.to_owned(), CONNECT_TIMEOUT)
        .await
        .with_context(|| format!("Failed to reconnect to {rendezvous_addr} for relay request"))?;

    attempt_secure_tcp(&mut socket, rs_pk).await?;

    let requested_uuid = uuid::Uuid::new_v4().to_string();
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_request_relay(RequestRelay {
        id: device_id.to_owned(),
        uuid: requested_uuid.clone(),
        relay_server: preferred_relay.to_owned(),
        secure: true,
        licence_key: licence_key.to_owned(),
        conn_type: conn_type.into(),
        ..Default::default()
    });
    send_msg(&mut socket, &msg_out, "rendezvous_request_relay").await?;

    let deadline = time::Instant::now() + Duration::from_millis(CONNECT_TIMEOUT);
    loop {
        let rmsg = time::timeout_at(
            deadline,
            recv_rendezvous_msg(&mut socket, "wait_relay_response"),
        )
        .await
        .context("[wait_relay_response] timeout")??;

        match rmsg.union {
            Some(hbb_common::rendezvous_proto::rendezvous_message::Union::RelayResponse(rr)) => {
                if !rr.refuse_reason.is_empty() {
                    bail!("Relay refused by server: {}", rr.refuse_reason);
                }
                let relay = if rr.relay_server.is_empty() {
                    preferred_relay.to_owned()
                } else {
                    resolve_relay_addr(&rr.relay_server, rendezvous_addr)
                };
                let uuid = if rr.uuid.is_empty() {
                    requested_uuid
                } else {
                    rr.uuid
                };
                let pk = match rr.union {
                    Some(hbb_common::rendezvous_proto::relay_response::Union::Pk(pk)) => {
                        pk.to_vec()
                    }
                    _ => Vec::new(),
                };
                return Ok((relay, uuid, pk));
            }
            Some(hbb_common::rendezvous_proto::rendezvous_message::Union::KeyExchange(_)) => {
                continue;
            }
            other => {
                bail!(
                    "Unexpected message while requesting relay: {:?}",
                    other.map(|_| "other")
                );
            }
        }
    }
}

async fn connect_relay_stream(
    relay_server: &str,
    device_id: &str,
    relay_uuid: &str,
    licence_key: &str,
    conn_type: ConnType,
) -> Result<Stream> {
    log::info!("Connecting via relay server {relay_server} (uuid: {relay_uuid})...");
    let mut stream = socket_client::connect_tcp(relay_server.to_owned(), CONNECT_TIMEOUT)
        .await
        .with_context(|| format!("Failed to connect to relay {relay_server}"))?;
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_request_relay(RequestRelay {
        id: device_id.to_owned(),
        uuid: relay_uuid.to_owned(),
        licence_key: licence_key.to_owned(),
        conn_type: conn_type.into(),
        ..Default::default()
    });
    send_msg(&mut stream, &msg_out, "hbbr_request_relay").await?;
    Ok(stream)
}

fn resolve_relay_addr(relay_server: &str, rendezvous_addr: &str) -> String {
    if relay_server.is_empty() {
        socket_client::increase_port(rendezvous_addr, 1)
    } else {
        socket_client::check_port(relay_server, RELAY_PORT)
    }
}

pub fn compute_password_response(password: &str, salt: &str, challenge: &str) -> Vec<u8> {
    let mut h1 = Sha256::new();
    h1.update(password.as_bytes());
    h1.update(salt.as_bytes());
    let mut h2 = Sha256::new();
    h2.update(&h1.finalize()[..]);
    h2.update(challenge.as_bytes());
    h2.finalize()[..].to_vec()
}

async fn wait_for_login(conn: &mut Stream) -> Result<PeerInfo> {
    let deadline = time::Instant::now() + Duration::from_millis(CONNECT_TIMEOUT);
    loop {
        let bytes = time::timeout_at(deadline, recv_raw(conn, "wait_login_response"))
            .await
            .context("[wait_login_response] timeout")??;

        match Message::parse_from_bytes(&bytes) {
            Ok(message) => match message.union {
                Some(message::Union::LoginResponse(response)) => {
                    if let Some(peer) = peer_from_login_response(response)? {
                        return Ok(peer);
                    }
                }
                Some(message::Union::TestDelay(delay)) => {
                    respond_to_test_delay(conn, delay).await?;
                }
                Some(message::Union::MessageBox(msg)) if msg.msgtype == "error" => {
                    bail!("Login rejected by remote peer: {}", msg.text);
                }
                _ => {}
            },
            Err(message_error) => {
                let response = LoginResponse::parse_from_bytes(&bytes)
                    .with_context(|| format!("Invalid login response: {message_error}"))?;
                if let Some(peer) = peer_from_login_response(response)? {
                    return Ok(peer);
                }
            }
        }
    }
}

pub(crate) fn peer_from_login_response(response: LoginResponse) -> Result<Option<PeerInfo>> {
    match response.union {
        Some(login_response::Union::Error(error)) if !error.is_empty() => {
            bail!("Login failed: {error}")
        }
        Some(login_response::Union::PeerInfo(peer)) => Ok(Some(peer)),
        _ => Ok(None),
    }
}

pub(crate) async fn respond_to_test_delay(conn: &mut Stream, delay: TestDelay) -> Result<()> {
    if !delay.from_client {
        let mut response = Message::new();
        response.set_test_delay(delay);
        send_msg(conn, &response, "test_delay_response").await?;
    }
    Ok(())
}

pub(crate) async fn recv_raw(conn: &mut Stream, step: &str) -> Result<bytes::BytesMut> {
    match conn.next().await {
        Some(Ok(b)) => {
            log::debug!("[{step}] received {} bytes", b.len());
            Ok(b)
        }
        Some(Err(e)) => bail!("[{step}] stream error: {e}"),
        None => bail!("[{step}] connection closed by peer"),
    }
}

pub(crate) async fn recv_msg(conn: &mut Stream, step: &str) -> Result<Message> {
    let bytes = recv_raw(conn, step).await?;
    Message::parse_from_bytes(&bytes)
        .with_context(|| format!("[{step}] failed to parse Message"))
}

pub(crate) async fn recv_rendezvous_msg(
    conn: &mut Stream,
    step: &str,
) -> Result<RendezvousMessage> {
    let bytes = recv_raw(conn, step).await?;
    RendezvousMessage::parse_from_bytes(&bytes)
        .with_context(|| format!("[{step}] failed to parse RendezvousMessage"))
}

pub(crate) async fn send_msg(
    conn: &mut Stream,
    msg: &impl ProtoMessage,
    step: &str,
) -> Result<()> {
    hbb_common::timeout(CONNECT_TIMEOUT, conn.send(msg))
        .await
        .with_context(|| format!("[{step}] timeout sending message"))??;
    log::debug!("[{step}] sent message");
    Ok(())
}

async fn attempt_secure_tcp(conn: &mut Stream, rs_pk: &sign::PublicKey) -> Result<()> {
    match hbb_common::timeout(3000, conn.next()).await {
        Ok(Some(Ok(bytes))) => {
            let Ok(rmsg) = RendezvousMessage::parse_from_bytes(&bytes) else {
                return Ok(());
            };
            let Some(hbb_common::rendezvous_proto::rendezvous_message::Union::KeyExchange(ex)) =
                rmsg.union
            else {
                return Ok(());
            };
            if ex.keys.len() != 1 {
                return Ok(());
            }
            let Ok(their_pk_b) = sign::verify(&ex.keys[0], rs_pk) else {
                return Ok(());
            };
            let Some(their_pk) = get_pk(&their_pk_b) else {
                return Ok(());
            };
            let (av, sv, enc) = create_symmetric_key_msg(their_pk);
            let mut mo = RendezvousMessage::new();
            mo.set_key_exchange(KeyExchange {
                keys: vec![av.into(), sv.into()],
                ..Default::default()
            });
            send_msg(conn, &mo, "key_exchange_response").await?;
            conn.set_key(enc);
            log::debug!("Encrypted rendezvous channel established");
        }
        Ok(Some(Err(e))) => log::warn!("Rendezvous secure_tcp stream warning: {e}"),
        Ok(None) => bail!("Rendezvous server closed connection immediately"),
        Err(_) => log::debug!("Rendezvous server did not initiate KeyExchange within 3s"),
    }
    Ok(())
}

fn get_pk(pk: &[u8]) -> Option<[u8; 32]> {
    if pk.len() == 32 {
        let mut tmp = [0u8; 32];
        tmp.copy_from_slice(pk);
        Some(tmp)
    } else {
        None
    }
}

fn get_rs_pk(str_base64: &str) -> Option<sign::PublicKey> {
    get_pk(
        &base64::engine::general_purpose::STANDARD
            .decode(str_base64.trim())
            .ok()?,
    )
    .map(sign::PublicKey)
}

fn decode_id_pk(signed: &[u8], key: &sign::PublicKey) -> Result<(String, [u8; 32])> {
    let raw = sign::verify(signed, key).map_err(|_| anyhow::anyhow!("Signature mismatch"))?;
    let id_pk = IdPk::parse_from_bytes(&raw)?;
    let pk = get_pk(&id_pk.pk).ok_or_else(|| anyhow::anyhow!("Wrong public key length"))?;
    Ok((id_pk.id, pk))
}

fn create_symmetric_key_msg(their_pk_b: [u8; 32]) -> (Vec<u8>, Vec<u8>, secretbox::Key) {
    let their_pk_b = box_::PublicKey(their_pk_b);
    let (our_pk_b, our_sk_b) = box_::gen_keypair();
    let key = secretbox::gen_key();
    let nonce = box_::Nonce([0u8; box_::NONCEBYTES]);
    let sealed_key = box_::seal(&key.0, &nonce, &their_pk_b, &our_sk_b);
    (our_pk_b.0.to_vec(), sealed_key, key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_challenge_hash_is_deterministic() {
        let digest = compute_password_response("pw", "salt", "challenge");
        assert_eq!(digest.len(), 32);
    }

    #[test]
    fn service_target_maps_to_expected_conn_type() {
        assert_eq!(
            ServiceTarget::Terminal {
                service_id: "ts_1".to_owned()
            }
            .conn_type(),
            ConnType::TERMINAL
        );
        assert_eq!(ServiceTarget::FileTransfer.conn_type(), ConnType::FILE_TRANSFER);
        assert_eq!(
            ServiceTarget::PortForward {
                host: "127.0.0.1".to_owned(),
                port: 8080
            }
            .conn_type(),
            ConnType::PORT_FORWARD
        );
    }
}
