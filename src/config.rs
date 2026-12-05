use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::{process::Command, sync::RwLock};

pub const DEFAULT_RENDEZVOUS_PORT: u16 = 21116;
pub const INTERNAL_PRINT_CONFIG_ENV: &str = "RUSTSHELL_INTERNAL_PRINT_CONFIG";

#[derive(Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct ConnectionConfig {
    pub server: String,
    pub port: u16,
    pub key: String,
    pub password: String,
    #[serde(default)]
    pub os_user: String,
    #[serde(default)]
    pub os_pass: String,
    #[serde(default)]
    pub rustdesk_dir: Option<PathBuf>,
}

impl fmt::Debug for ConnectionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionConfig")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("key", &if self.key.is_empty() { "" } else { "<redacted>" })
            .field(
                "password",
                &if self.password.is_empty() {
                    ""
                } else {
                    "<redacted>"
                },
            )
            .field("os_user", &self.os_user)
            .field(
                "os_pass",
                &if self.os_pass.is_empty() {
                    ""
                } else {
                    "<redacted>"
                },
            )
            .field("rustdesk_dir", &self.rustdesk_dir)
            .finish()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SavedDevice {
    pub id: String,
    pub hostname: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub alias: String,
    pub platform: String,
    pub username: String,
}

#[derive(Debug, Default, Deserialize)]
struct RustDeskToml {
    #[serde(default)]
    rendezvous_server: String,
    #[serde(default)]
    options: std::collections::HashMap<String, toml::Value>,
}

#[derive(Debug, Default, Deserialize)]
struct PeerToml {
    #[serde(default)]
    alias: String,
    #[serde(default)]
    info: PeerInfoSection,
    #[serde(default)]
    options: std::collections::HashMap<String, toml::Value>,
}

#[derive(Debug, Default, Deserialize)]
struct PeerInfoSection {
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    platform: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    alias: String,
}

#[derive(Clone)]
pub struct McpConfigProvider {
    wrapper: Option<PathBuf>,
    explicit_rustdesk_dir: Option<PathBuf>,
    explicit_password_file: Option<PathBuf>,
    cached_wrapper_cfg: Arc<RwLock<Option<ConnectionConfig>>>,
}

impl McpConfigProvider {
    pub fn new(
        wrapper: Option<PathBuf>,
        explicit_rustdesk_dir: Option<PathBuf>,
        explicit_password_file: Option<PathBuf>,
    ) -> Result<Self> {
        if let Some(wrapper_path) = &wrapper {
            if !wrapper_path.is_file() {
                bail!(
                    "RustShell wrapper is not a file: {}",
                    wrapper_path.display()
                );
            }
        }
        if let Some(pw_file) = &explicit_password_file {
            if !pw_file.is_file() {
                bail!("Password file does not exist: {}", pw_file.display());
            }
        }
        Ok(Self {
            wrapper,
            explicit_rustdesk_dir,
            explicit_password_file,
            cached_wrapper_cfg: Arc::new(RwLock::new(None)),
        })
    }

    pub async fn rustdesk_dir(&self) -> PathBuf {
        if let Some(dir) = &self.explicit_rustdesk_dir {
            return dir.clone();
        }
        if let Some(env_dir) = std::env::var_os("RUSTDESK_CONFIG_DIR") {
            if !env_dir.is_empty() {
                return PathBuf::from(env_dir);
            }
        }
        if let Some(cfg) = self.cached_wrapper_cfg.read().await.as_ref() {
            if let Some(dir) = &cfg.rustdesk_dir {
                return dir.clone();
            }
        }
        if self.wrapper.is_some() {
            if let Ok(cfg) = self.load_or_refresh_wrapper_config(false).await {
                if let Some(dir) = cfg.rustdesk_dir {
                    return dir;
                }
            }
        }
        default_rustdesk_dir()
    }

    pub async fn list_devices(&self) -> Result<Vec<SavedDevice>> {
        let dir = self.rustdesk_dir().await;
        let peers_dir = dir.join("peers");
        tokio::task::spawn_blocking(move || list_saved_devices_in_dir(&peers_dir))
            .await
            .context("device discovery worker panicked")?
    }

    pub async fn resolve_device_config(&self, device_id: &str) -> Result<ConnectionConfig> {
        validate_device_id(device_id).map_err(anyhow::Error::msg)?;

        let dir = self.rustdesk_dir().await;
        let peers_dir = dir.join("peers");
        let peer_file = peers_dir.join(format!("{device_id}.toml"));
        if !peer_file.is_file() {
            bail!("RustDesk device is not in the current saved-device list: {device_id}");
        }

        let mut cfg = if self.wrapper.is_some() {
            self.load_or_refresh_wrapper_config(false).await?
        } else {
            ConnectionConfig {
                rustdesk_dir: Some(dir.clone()),
                ..Default::default()
            }
        };

        // Allow live environment overrides and live RustDesk2.toml fallback
        apply_env_and_toml_fallbacks(&mut cfg, &dir, self.explicit_password_file.as_deref())?;

        if cfg.server.is_empty() {
            bail!(
                "RustDesk rendezvous server is not configured (checked wrapper, RUSTSHELL_SERVER, and {})",
                dir.join("RustDesk2.toml").display()
            );
        }
        if cfg.password.is_empty() {
            bail!(
                "RustDesk device password is empty (configure wrapper, RUSTSHELL_PASSWORD, or --password-file)"
            );
        }
        Ok(cfg)
    }

    pub async fn invalidate_cache(&self) {
        *self.cached_wrapper_cfg.write().await = None;
    }

    async fn load_or_refresh_wrapper_config(&self, force: bool) -> Result<ConnectionConfig> {
        if !force {
            if let Some(cached) = self.cached_wrapper_cfg.read().await.clone() {
                return Ok(cached);
            }
        }
        let wrapper = self
            .wrapper
            .as_ref()
            .context("no wrapper configured")?
            .clone();

        let loaded = probe_wrapper_config(&wrapper, self.explicit_rustdesk_dir.as_deref()).await?;
        *self.cached_wrapper_cfg.write().await = Some(loaded.clone());
        Ok(loaded)
    }
}

pub fn default_rustdesk_dir() -> PathBuf {
    if let Some(env_dir) = std::env::var_os("RUSTDESK_CONFIG_DIR") {
        if !env_dir.is_empty() {
            return PathBuf::from(env_dir);
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join("Library/Preferences/com.carriez.RustDesk");
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return PathBuf::from(appdata).join("RustDesk").join("config");
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            if !xdg.is_empty() {
                return PathBuf::from(xdg).join("rustdesk");
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(".config/rustdesk");
        }
    }
    PathBuf::from(".")
}

pub fn validate_device_id(device_id: &str) -> std::result::Result<(), String> {
    if device_id.is_empty() {
        return Err("device_id cannot be empty".to_owned());
    }
    if device_id.len() > 64 {
        return Err("device_id exceeds 64 characters".to_owned());
    }
    let mut bytes = device_id.bytes();
    let Some(first) = bytes.next() else {
        return Err("device_id cannot be empty".to_owned());
    };
    if !first.is_ascii_alphanumeric() {
        return Err("device_id must start with an ASCII letter or digit".to_owned());
    }
    if !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        return Err("device_id may only contain ASCII letters, digits, '_' or '-'".to_owned());
    }
    Ok(())
}

pub fn list_saved_devices_in_dir(peers_dir: &Path) -> Result<Vec<SavedDevice>> {
    if !peers_dir.is_dir() {
        bail!(
            "RustDesk peers directory was not found: {}",
            peers_dir.display()
        );
    }

    let mut devices = Vec::new();
    let entries = std::fs::read_dir(peers_dir)
        .with_context(|| format!("failed to read peers directory {}", peers_dir.display()))?;

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("toml") {
            continue;
        }
        if !path.is_file() {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if validate_device_id(stem).is_err() {
            continue;
        }
        let content = match std::fs::read_to_string(&path) {
            Ok(c) => c,
            Err(_) => continue,
        };
        devices.push(parse_peer_toml(stem, &content));
    }

    devices.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(devices)
}

pub fn parse_peer_toml(id: &str, content: &str) -> SavedDevice {
    let parsed: PeerToml = toml::from_str(content).unwrap_or_default();

    let hostname = non_empty_or(parsed.info.hostname.trim(), "Unknown device");
    let platform = non_empty_or(parsed.info.platform.trim(), "Unknown OS");
    let username = non_empty_or(parsed.info.username.trim(), "Unknown user");

    let option_alias = parsed
        .options
        .get("alias")
        .and_then(toml_value_as_str)
        .unwrap_or("")
        .trim();
    let alias = if !option_alias.is_empty() {
        option_alias.to_owned()
    } else if !parsed.info.alias.trim().is_empty() {
        parsed.info.alias.trim().to_owned()
    } else {
        parsed.alias.trim().to_owned()
    };

    SavedDevice {
        id: id.to_owned(),
        hostname,
        alias,
        platform,
        username,
    }
}

pub fn read_rustdesk_server_config(rustdesk_dir: &Path) -> Result<(String, u16, String)> {
    let config_path = rustdesk_dir.join("RustDesk2.toml");
    let content = std::fs::read_to_string(&config_path)
        .with_context(|| format!("failed to read {}", config_path.display()))?;
    parse_rustdesk_server_toml(&content)
}

pub fn parse_rustdesk_server_toml(content: &str) -> Result<(String, u16, String)> {
    let parsed: RustDeskToml =
        toml::from_str(content).context("invalid RustDesk2.toml syntax")?;
    let custom_rv = parsed
        .options
        .get("custom-rendezvous-server")
        .and_then(toml_value_as_str)
        .unwrap_or("")
        .trim();
    let endpoint = if !parsed.rendezvous_server.trim().is_empty() {
        parsed.rendezvous_server.trim()
    } else {
        custom_rv
    };
    let (server, port) = if endpoint.is_empty() {
        (String::new(), DEFAULT_RENDEZVOUS_PORT)
    } else {
        parse_rendezvous_endpoint(endpoint, DEFAULT_RENDEZVOUS_PORT)
    };
    let key = parsed
        .options
        .get("key")
        .and_then(toml_value_as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    Ok((server, port, key))
}

pub fn parse_rendezvous_endpoint(endpoint: &str, default_port: u16) -> (String, u16) {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return (String::new(), default_port);
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host_inside, tail)) = rest.split_once(']') {
            if let Some(port_str) = tail.strip_prefix(':') {
                if let Ok(port) = port_str.parse::<u16>() {
                    return (format!("[{host_inside}]"), port);
                }
            }
            return (format!("[{host_inside}]"), default_port);
        }
    }
    let colon_count = trimmed.bytes().filter(|&b| b == b':').count();
    if colon_count == 1 {
        if let Some((host, port_str)) = trimmed.rsplit_once(':') {
            if !host.is_empty() {
                if let Ok(port) = port_str.parse::<u16>() {
                    return (host.to_owned(), port);
                }
            }
        }
    } else if colon_count > 1 && !trimmed.starts_with('[') {
        return (format!("[{trimmed}]"), default_port);
    }
    (trimmed.to_owned(), default_port)
}

fn apply_env_and_toml_fallbacks(
    cfg: &mut ConnectionConfig,
    rustdesk_dir: &Path,
    password_file: Option<&Path>,
) -> Result<()> {
    if let Ok(server) = std::env::var("RUSTSHELL_SERVER") {
        if !server.trim().is_empty() {
            let (host, port) = parse_rendezvous_endpoint(&server, DEFAULT_RENDEZVOUS_PORT);
            cfg.server = host;
            if port != DEFAULT_RENDEZVOUS_PORT || cfg.port == 0 {
                cfg.port = port;
            }
        }
    }
    if let Ok(port_str) = std::env::var("RUSTSHELL_PORT") {
        if let Ok(port) = port_str.trim().parse::<u16>() {
            cfg.port = port;
        }
    }
    if let Ok(key) = std::env::var("RUSTSHELL_KEY") {
        if !key.trim().is_empty() {
            cfg.key = key.trim().to_owned();
        }
    }
    if let Ok(pw) = std::env::var("RUSTSHELL_PASSWORD") {
        if !pw.is_empty() {
            cfg.password = pw;
        }
    }
    if cfg.password.is_empty() {
        let pw_file = password_file
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("RUSTSHELL_PASSWORD_FILE").map(PathBuf::from));
        if let Some(path) = pw_file {
            let raw = std::fs::read_to_string(&path)
                .with_context(|| format!("failed to read password file {}", path.display()))?;
            cfg.password = raw.trim_end_matches(['\r', '\n']).to_owned();
        }
    }
    if let Ok(os_user) = std::env::var("RUSTSHELL_OS_USER") {
        if !os_user.is_empty() {
            cfg.os_user = os_user;
        }
    }
    if let Ok(os_pass) = std::env::var("RUSTSHELL_OS_PASS") {
        if !os_pass.is_empty() {
            cfg.os_pass = os_pass;
        }
    }

    if cfg.server.is_empty() || cfg.key.is_empty() {
        if let Ok((toml_server, toml_port, toml_key)) = read_rustdesk_server_config(rustdesk_dir) {
            if cfg.server.is_empty() && !toml_server.is_empty() {
                cfg.server = toml_server;
                if cfg.port == 0 {
                    cfg.port = toml_port;
                }
            }
            if cfg.key.is_empty() && !toml_key.is_empty() {
                cfg.key = toml_key;
            }
        }
    }
    if cfg.port == 0 {
        cfg.port = DEFAULT_RENDEZVOUS_PORT;
    }
    Ok(())
}

async fn probe_wrapper_config(
    wrapper: &Path,
    explicit_rustdesk_dir: Option<&Path>,
) -> Result<ConnectionConfig> {
    // Strategy 1: fast `wrapper mcp-config` JSON handshake (<5ms, zero network).
    if let Ok(cfg) = run_wrapper_mcp_config(wrapper, explicit_rustdesk_dir).await {
        return Ok(cfg);
    }

    // Strategy 2: backward-compatible env intercept for unmodified v0.5.x wrappers
    // that set RUSTSHELL_* and `exec "$rustshell_bin" session <PEER_ID>`.
    let base_dir = explicit_rustdesk_dir
        .map(PathBuf::from)
        .unwrap_or_else(default_rustdesk_dir);
    let peers_dir = base_dir.join("peers");
    if let Ok(devices) = list_saved_devices_in_dir(&peers_dir) {
        if let Some(first) = devices.first() {
            if let Ok(cfg) =
                run_legacy_wrapper_env_probe(wrapper, &first.id, explicit_rustdesk_dir).await
            {
                return Ok(cfg);
            }
        }
    }

    bail!(
        "wrapper {} did not respond to `mcp-config` and could not be probed via saved peers",
        wrapper.display()
    )
}

async fn run_wrapper_mcp_config(
    wrapper: &Path,
    explicit_rustdesk_dir: Option<&Path>,
) -> Result<ConnectionConfig> {
    let mut cmd = Command::new(wrapper);
    cmd.arg("mcp-config")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(dir) = explicit_rustdesk_dir {
        cmd.env("RUSTDESK_CONFIG_DIR", dir);
    }
    let child = cmd
        .spawn()
        .with_context(|| format!("failed to start wrapper {}", wrapper.display()))?;
    let output = tokio::time::timeout(Duration::from_secs(5), child.wait_with_output())
        .await
        .context("wrapper mcp-config timed out after 5s")??;
    if !output.status.success() {
        bail!("wrapper mcp-config exited with {}", output.status);
    }
    let parsed: ConnectionConfig = serde_json::from_slice(output.stdout.trim_ascii())
        .context("invalid JSON from wrapper mcp-config")?;
    Ok(parsed)
}

async fn run_legacy_wrapper_env_probe(
    wrapper: &Path,
    sample_device_id: &str,
    explicit_rustdesk_dir: Option<&Path>,
) -> Result<ConnectionConfig> {
    let self_exe = std::env::current_exe().context("cannot locate current rustshell executable")?;
    let mut cmd = Command::new(wrapper);
    cmd.args(["session", sample_device_id])
        .env("RUSTSHELL_BIN", &self_exe)
        .env(INTERNAL_PRINT_CONFIG_ENV, "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(dir) = explicit_rustdesk_dir {
        cmd.env("RUSTDESK_CONFIG_DIR", dir);
    }
    let child = cmd
        .spawn()
        .with_context(|| format!("failed to probe legacy wrapper {}", wrapper.display()))?;
    let output = tokio::time::timeout(Duration::from_secs(5), child.wait_with_output())
        .await
        .context("legacy wrapper probe timed out after 5s")??;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("legacy wrapper probe failed: {}", stderr.trim());
    }
    let parsed: ConnectionConfig = serde_json::from_slice(output.stdout.trim_ascii())
        .context("invalid JSON from legacy wrapper probe")?;
    Ok(parsed)
}

pub fn print_internal_config_from_env() -> Result<()> {
    let server_raw = std::env::var("RUSTSHELL_SERVER").unwrap_or_default();
    let (server, parsed_port) = parse_rendezvous_endpoint(&server_raw, DEFAULT_RENDEZVOUS_PORT);
    let port = std::env::var("RUSTSHELL_PORT")
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(parsed_port);
    let cfg = ConnectionConfig {
        server,
        port,
        key: std::env::var("RUSTSHELL_KEY").unwrap_or_default(),
        password: std::env::var("RUSTSHELL_PASSWORD").unwrap_or_default(),
        os_user: std::env::var("RUSTSHELL_OS_USER").unwrap_or_default(),
        os_pass: std::env::var("RUSTSHELL_OS_PASS").unwrap_or_default(),
        rustdesk_dir: std::env::var_os("RUSTDESK_CONFIG_DIR").map(PathBuf::from),
    };
    println!("{}", serde_json::to_string(&cfg)?);
    Ok(())
}

fn toml_value_as_str(value: &toml::Value) -> Option<&str> {
    value.as_str()
}

fn non_empty_or(value: &str, fallback: &str) -> String {
    if value.is_empty() {
        fallback.to_owned()
    } else {
        value.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_id_accepts_numeric_and_custom_alphanumeric_ids() {
        assert!(validate_device_id("134222114").is_ok());
        assert!(validate_device_id("office-mac_01").is_ok());
        assert!(validate_device_id("").is_err());
        assert!(validate_device_id("-leading").is_err());
        assert!(validate_device_id("../escape").is_err());
        assert!(validate_device_id("a/b").is_err());
        assert!(validate_device_id("123 456").is_err());
    }

    #[test]
    fn connection_config_debug_redacts_secrets() {
        let cfg = ConnectionConfig {
            server: "hbbs.example.test".to_owned(),
            port: 21116,
            key: "super-secret-key".to_owned(),
            password: "super-secret-password".to_owned(),
            os_user: "Administrator".to_owned(),
            os_pass: "super-secret-os-pass".to_owned(),
            rustdesk_dir: None,
        };
        let rendered = format!("{cfg:?}");
        assert!(rendered.contains("hbbs.example.test"));
        assert!(!rendered.contains("super-secret-key"));
        assert!(!rendered.contains("super-secret-password"));
        assert!(!rendered.contains("super-secret-os-pass"));
        assert!(rendered.contains("<redacted>"));
    }

    #[test]
    fn parses_rustdesk_server_toml_with_options_and_ports() {
        let toml = r#"
rendezvous_server = 'hbbs.example.test:61116'
nat_type = 1

[options]
key = 'AbCdEf123=='
custom-rendezvous-server = 'fallback.example.test'
"#;
        let (server, port, key) = parse_rustdesk_server_toml(toml).unwrap();
        assert_eq!(server, "hbbs.example.test");
        assert_eq!(port, 61116);
        assert_eq!(key, "AbCdEf123==");
    }

    #[test]
    fn parses_ipv6_and_host_port_endpoints() {
        assert_eq!(
            parse_rendezvous_endpoint("[2001:db8::1]:21120", 21116),
            ("[2001:db8::1]".to_owned(), 21120)
        );
        assert_eq!(
            parse_rendezvous_endpoint("2001:db8::1", 21116),
            ("[2001:db8::1]".to_owned(), 21116)
        );
        assert_eq!(
            parse_rendezvous_endpoint("relay.example.com", 21116),
            ("relay.example.com".to_owned(), 21116)
        );
    }

    #[test]
    fn parses_peer_toml_with_alias_and_defaults() {
        let peer = r#"
password = [1, 2, 3]

[options]
alias = 'Prod Windows Runner'

[info]
hostname = 'WIN-SERVER01'
platform = 'Windows'
username = 'Administrator'
"#;
        let device = parse_peer_toml("987654321", peer);
        assert_eq!(device.id, "987654321");
        assert_eq!(device.hostname, "WIN-SERVER01");
        assert_eq!(device.alias, "Prod Windows Runner");
        assert_eq!(device.platform, "Windows");
        assert_eq!(device.username, "Administrator");

        let minimal = parse_peer_toml("111222333", "");
        assert_eq!(minimal.hostname, "Unknown device");
        assert_eq!(minimal.platform, "Unknown OS");
        assert_eq!(minimal.username, "Unknown user");
        assert!(minimal.alias.is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mcp_config_provider_loads_wrapper_mcp_config_and_enforces_saved_peers() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = std::env::temp_dir().join(format!(
            "rustshell_cfg_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since( std::time::UNIX_EPOCH )
                .unwrap()
                .as_nanos()
        ));
        let peers_dir = tmp.join("peers");
        std::fs::create_dir_all(&peers_dir).unwrap();
        std::fs::write(
            peers_dir.join("123456789.toml"),
            "[options]\nalias = 'Office Mac'\n[info]\nhostname = 'Mac-Pro'\nplatform = 'Mac OS'\nusername = 'dev'\n",
        )
        .unwrap();

        let wrapper = tmp.join("wrapper.sh");
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"mcp-config\" ]; then\n  printf '{{\"server\":\"hbbs.internal.test\",\"port\":21116,\"key\":\"k123\",\"password\":\"pw456\",\"rustdesk_dir\":\"{}\"}}\\n'\n  exit 0\nfi\nexit 1\n",
            tmp.display()
        );
        std::fs::write(&wrapper, script).unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o700)).unwrap();

        let provider = McpConfigProvider::new(Some(wrapper), None, None).unwrap();
        let devices = provider.list_devices().await.unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].id, "123456789");
        assert_eq!(devices[0].alias, "Office Mac");

        let cfg = provider.resolve_device_config("123456789").await.unwrap();
        assert_eq!(cfg.server, "hbbs.internal.test");
        assert_eq!(cfg.password, "pw456");

        let unsaved = provider.resolve_device_config("999999999").await;
        assert!(unsaved.is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
