use std::fs;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use avrora_proto::InviteV1;
use serde::{Deserialize, Serialize};
use sha2::Digest;

use crate::error::{CoreError, Result};

/// Default control port for Tauri-managed local Avrora (avoids clash with `make up` on :7432).
pub const DEFAULT_LOCAL_CONTROL_PORT: u16 = 17432;
/// Default HTTP admin port for local Avrora (avoids clash with `make up` on :18787).
pub const DEFAULT_LOCAL_HTTP_PORT: u16 = 28787;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalServerStatus {
    pub initialized: bool,
    pub running: bool,
    pub control_port: u16,
    pub http_port: u16,
    pub data_dir: String,
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocalPorts {
    control_port: u16,
    http_port: u16,
}

pub struct LocalServer {
    root: PathBuf,
    child: Option<Child>,
    control_port: u16,
    http_port: u16,
}

impl LocalServer {
    pub fn new(root: PathBuf) -> Self {
        let ports = load_ports(&root).unwrap_or(LocalPorts {
            control_port: DEFAULT_LOCAL_CONTROL_PORT,
            http_port: DEFAULT_LOCAL_HTTP_PORT,
        });
        Self {
            root,
            child: None,
            control_port: ports.control_port,
            http_port: ports.http_port,
        }
    }

    fn control_dir(&self) -> PathBuf {
        self.root.join("control")
    }

    fn db_path(&self) -> PathBuf {
        self.root.join("data").join("store.dbs.json")
    }

    fn serve_log(&self) -> PathBuf {
        self.root.join("avrora.serve.log")
    }

    fn ports_path(&self) -> PathBuf {
        self.root.join("ports.json")
    }

    pub fn status(&mut self) -> LocalServerStatus {
        self.reap();
        LocalServerStatus {
            initialized: self.control_dir().join("tls/server.crt").is_file(),
            running: self.child.is_some() || port_open(self.control_port),
            control_port: self.control_port,
            http_port: self.http_port,
            data_dir: self.root.display().to_string(),
            pid: self.child.as_ref().map(|c| c.id()),
        }
    }

    pub fn init(&mut self, control_port: u16) -> Result<InviteV1> {
        fs::create_dir_all(self.root.join("data")).map_err(CoreError::io)?;
        fs::create_dir_all(self.control_dir()).map_err(CoreError::io)?;

        self.control_port = if control_port == 0 {
            free_port(DEFAULT_LOCAL_CONTROL_PORT)?
        } else {
            ensure_port_free(control_port)?
        };
        self.http_port = free_port(DEFAULT_LOCAL_HTTP_PORT)?;
        self.save_ports()?;

        let bin = resolve_avrora_bin()?;
        let port = self.control_port.to_string();
        let status = Command::new(&bin)
            .args([
                "init",
                "--data-dir",
                &self.control_dir().display().to_string(),
                "--invite-host",
                "127.0.0.1",
                "--invite-port",
                &port,
            ])
            .status()
            .map_err(|e| CoreError::Local(format!("spawn avrora init: {e}")))?;
        if !status.success() {
            // already initialized is ok if certs exist
            if !self.control_dir().join("tls/server.crt").is_file() {
                return Err(CoreError::Local("avrora init failed".into()));
            }
        }

        self.write_invite()
    }

    pub fn invite(&self) -> Result<InviteV1> {
        build_local_invite(&self.control_dir(), self.control_port, self.root.as_path())
    }

    pub fn start(&mut self) -> Result<()> {
        self.reap();
        if self.child.is_some() {
            return Ok(());
        }
        if port_open(self.control_port) {
            // Already serving (possibly from a previous client session).
            return Ok(());
        }
        if !self.control_dir().join("tls/server.crt").is_file() {
            return Err(CoreError::Local(
                "local server not initialized; call local_init first".into(),
            ));
        }

        // Re-pick ports if defaults are taken by another Avrora (e.g. `make up`).
        if !is_port_free(self.control_port) {
            self.control_port = free_port(DEFAULT_LOCAL_CONTROL_PORT)?;
        }
        if !is_port_free(self.http_port) {
            self.http_port = free_port(DEFAULT_LOCAL_HTTP_PORT)?;
        }
        self.save_ports()?;
        // Refresh invite JSON (keeps prior bootstrap token if already consumed).
        let invite = self.refresh_invite_file()?;

        let bin = resolve_avrora_bin()?;
        fs::create_dir_all(self.root.join("data")).map_err(CoreError::io)?;
        let log_path = self.serve_log();
        let log = fs::File::create(&log_path).map_err(CoreError::io)?;
        let log_err = log.try_clone().map_err(CoreError::io)?;

        let child = Command::new(&bin)
            .arg("serve")
            .env("AVRORA_CONTROL_DIR", self.control_dir())
            .env("AVRORA_DATA", self.db_path())
            .env(
                "AVRORA_CONTROL_ADDR",
                format!("127.0.0.1:{}", self.control_port),
            )
            .env("AVRORA_ADDR", format!("127.0.0.1:{}", self.http_port))
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err))
            .spawn()
            .map_err(|e| CoreError::Local(format!("spawn avrora serve: {e}")))?;
        self.child = Some(child);

        if let Err(e) = wait_for_port(self.control_port, Duration::from_secs(5)) {
            let detail = read_log_tail(&log_path, 40);
            self.reap();
            let _ = self.stop();
            return Err(CoreError::Local(format!(
                "avrora serve failed to become ready on 127.0.0.1:{} ({e}). invite was {}:{}{}",
                self.control_port,
                invite.server,
                invite.port,
                if detail.is_empty() {
                    String::new()
                } else {
                    format!("\n--- avrora.serve.log ---\n{detail}")
                }
            )));
        }
        Ok(())
    }

    pub fn stop(&mut self) -> Result<()> {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        Ok(())
    }

    /// Current fingerprint of the local server cert (for matching enrolled profiles).
    pub fn server_fingerprint(&self) -> Result<String> {
        let server_pem =
            fs::read_to_string(self.control_dir().join("tls/server.crt")).map_err(CoreError::io)?;
        fingerprint_pem(&server_pem)
    }

    fn write_invite(&self) -> Result<InviteV1> {
        self.refresh_invite_file()
    }

    fn refresh_invite_file(&self) -> Result<InviteV1> {
        let invite = build_local_invite(&self.control_dir(), self.control_port, self.root.as_path())?;
        let invite_path = self.root.join("invite.local.json");
        fs::write(
            &invite_path,
            serde_json::to_string_pretty(&invite).map_err(|e| CoreError::Other(e.to_string()))?,
        )
        .map_err(CoreError::io)?;
        Ok(invite)
    }

    fn save_ports(&self) -> Result<()> {
        let ports = LocalPorts {
            control_port: self.control_port,
            http_port: self.http_port,
        };
        fs::write(
            self.ports_path(),
            serde_json::to_string_pretty(&ports).map_err(|e| CoreError::Other(e.to_string()))?,
        )
        .map_err(CoreError::io)?;
        Ok(())
    }

    fn reap(&mut self) {
        if let Some(child) = self.child.as_mut() {
            match child.try_wait() {
                Ok(Some(_)) => {
                    self.child = None;
                }
                Ok(None) => {}
                Err(_) => {
                    self.child = None;
                }
            }
        }
    }
}

impl Drop for LocalServer {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

pub fn build_local_invite(control_dir: &Path, port: u16, local_root: &Path) -> Result<InviteV1> {
    let token = read_bootstrap_token(control_dir, local_root)?;
    let ca_pem = fs::read_to_string(control_dir.join("tls/ca.crt")).map_err(CoreError::io)?;
    let server_pem =
        fs::read_to_string(control_dir.join("tls/server.crt")).map_err(CoreError::io)?;
    let server_fingerprint = fingerprint_pem(&server_pem)?;
    let invite = InviteV1 {
        version: InviteV1::VERSION,
        server: "127.0.0.1".into(),
        port,
        bootstrap_token: token,
        ca_pem,
        server_fingerprint,
    };
    invite
        .validate()
        .map_err(|e| CoreError::Invite(e.to_string()))?;
    Ok(invite)
}

fn read_bootstrap_token(control_dir: &Path, local_root: &Path) -> Result<String> {
    let live = control_dir.join("bootstrap.token");
    if live.is_file() {
        return Ok(fs::read_to_string(live)
            .map_err(CoreError::io)?
            .trim()
            .to_string());
    }
    // After first enroll the server deletes bootstrap.token. Reuse the copy from invite.local.json
    // so already-enrolled clients can reconnect without re-init.
    let cached = local_root.join("invite.local.json");
    if cached.is_file() {
        let raw = fs::read_to_string(&cached).map_err(CoreError::io)?;
        if let Ok(prev) = avrora_proto::parse_invite(&raw) {
            return Ok(prev.bootstrap_token);
        }
    }
    Err(CoreError::Local(
        "bootstrap.token missing (already used). If this device is not enrolled yet, run make reset-db \
or delete ~/.avrora/local-server and Initialize again. For make up / remote, paste the full Invite JSON \
(includes bootstrap_token) via Connect to server."
            .into(),
    ))
}

fn load_ports(root: &Path) -> Option<LocalPorts> {
    let raw = fs::read_to_string(root.join("ports.json")).ok()?;
    serde_json::from_str(&raw).ok()
}

fn fingerprint_pem(pem: &str) -> Result<String> {
    let der = rustls_pemfile::certs(&mut pem.as_bytes())
        .next()
        .ok_or_else(|| CoreError::Local("server.crt has no cert".into()))?
        .map_err(|e| CoreError::Local(e.to_string()))?;
    Ok(hex::encode(sha2::Sha256::digest(der.as_ref())))
}

fn resolve_avrora_bin() -> Result<PathBuf> {
    if let Ok(p) = std::env::var("AVRORA_SERVER_BIN") {
        let path = PathBuf::from(p);
        if path.is_file() {
            return Ok(path);
        }
    }
    if let Ok(path) = which("avrora") {
        return Ok(path);
    }
    let candidates = [
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../DataModelCore/target/debug/avrora"),
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../DataModelCore/target/release/avrora"),
    ];
    for c in candidates {
        if c.is_file() {
            return Ok(c);
        }
    }
    Err(CoreError::Local(
        "avrora binary not found; set AVRORA_SERVER_BIN or add to PATH".into(),
    ))
}

fn which(name: &str) -> std::io::Result<PathBuf> {
    let path = std::env::var_os("PATH").ok_or(std::io::Error::from(std::io::ErrorKind::NotFound))?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(std::io::Error::from(std::io::ErrorKind::NotFound))
}

fn is_port_free(port: u16) -> bool {
    std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
}

fn ensure_port_free(port: u16) -> Result<u16> {
    if is_port_free(port) {
        Ok(port)
    } else {
        Err(CoreError::Local(format!(
            "port {port} is already in use; stop the other Avrora or pass control_port=0 for auto"
        )))
    }
}

fn free_port(preferred: u16) -> Result<u16> {
    if is_port_free(preferred) {
        return Ok(preferred);
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(CoreError::io)?;
    Ok(listener.local_addr().map_err(CoreError::io)?.port())
}

fn port_open(port: u16) -> bool {
    TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(150),
    )
    .is_ok()
}

fn wait_for_port(port: u16, timeout: Duration) -> Result<()> {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if port_open(port) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(CoreError::Local(format!(
        "timed out waiting for 127.0.0.1:{port}"
    )))
}

fn read_log_tail(path: &Path, max_lines: usize) -> String {
    let Ok(raw) = fs::read_to_string(path) else {
        return String::new();
    };
    let lines: Vec<&str> = raw.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}
