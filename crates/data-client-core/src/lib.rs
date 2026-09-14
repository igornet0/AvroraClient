//! High-level DataClient Core API for Tauri / CLI.
//!
//! React must not touch TLS, bootstrap, or KeyPass — only invoke these APIs.

pub mod connection;
pub mod error;
pub mod invite;
pub mod local;
pub mod security;
pub mod session;

pub use avrora_proto::{DataRequest, DataResponse, InviteV1, parse_invite};
pub use connection::{
    AuthSetupInfo, ConnectionId, ConnectionKind, ConnectionSummary, DbLifecycle,
};
pub use error::{CoreError, Result};
pub use local::LocalServerStatus;
pub use security::SecurityStatus;

use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::Mutex;

use crate::connection::ConnectionStore;
use crate::local::LocalServer;
use crate::session::clear_session;

/// Orchestrator used by Tauri commands.
#[derive(Clone)]
pub struct ClientCore {
    home: PathBuf,
    inner: Arc<Mutex<ClientInner>>,
}

struct ClientInner {
    connections: ConnectionStore,
    local: LocalServer,
}

impl ClientCore {
    pub fn open(home: impl Into<PathBuf>) -> Result<Self> {
        let home = home.into();
        avrora_client::ensure_dir(&home).map_err(CoreError::io)?;
        let connections = ConnectionStore::load(&home)?;
        Ok(Self {
            home: home.clone(),
            inner: Arc::new(Mutex::new(ClientInner {
                connections,
                local: LocalServer::new(home.join("local-server")),
            })),
        })
    }

    pub fn home(&self) -> &PathBuf {
        &self.home
    }

    pub async fn list_connections(&self) -> Vec<ConnectionSummary> {
        let mut g = self.inner.lock().await;
        g.connections.prune_invalid();
        g.connections.summaries()
    }

    pub async fn local_status(&self) -> LocalServerStatus {
        self.inner.lock().await.local.status()
    }

    /// Initialize local Avrora (CA, server cert, bootstrap token) and return an invite for localhost.
    pub async fn local_init(&self, control_port: u16) -> Result<InviteV1> {
        let mut g = self.inner.lock().await;
        g.local.init(control_port)
    }

    pub async fn local_invite(&self) -> Result<InviteV1> {
        let g = self.inner.lock().await;
        g.local.invite()
    }

    pub fn preview_invite(json: &str) -> Result<InviteV1> {
        parse_invite(json).map_err(|e| CoreError::Invite(e.to_string()))
    }

    pub async fn local_start(&self) -> Result<()> {
        let mut g = self.inner.lock().await;
        g.local.start()
    }

    pub async fn local_stop(&self) -> Result<()> {
        let mut g = self.inner.lock().await;
        g.local.stop()
    }

    /// Start local Avrora and return an enrolled connection (bootstrap only if needed).
    pub async fn local_connect(&self) -> Result<ConnectionSummary> {
        {
            let mut g = self.inner.lock().await;
            let st = g.local.status();
            if !st.initialized {
                g.local.init(0)?;
            }
            g.local.start()?;
        }
        let invite_json = {
            let g = self.inner.lock().await;
            let fp = g.local.server_fingerprint()?;
            if let Some(existing) = g.connections.find_by_fingerprint(&fp) {
                if existing.enrolled {
                    return Ok(existing);
                }
            }
            let invite = g.local.invite()?;
            serde_json::to_string(&invite).map_err(|e| CoreError::Other(e.to_string()))?
        };
        self.connect_with_invite(&invite_json).await
    }

    /// Import invite JSON, bootstrap device if needed, save connection profile.
    pub async fn connect_with_invite(&self, invite_json: &str) -> Result<ConnectionSummary> {
        let invite = parse_invite(invite_json).map_err(|e| CoreError::Invite(e.to_string()))?;
        let mut g = self.inner.lock().await;
        g.connections
            .connect_with_invite(&self.home, invite)
            .await
    }

    pub async fn disconnect(&self, id: &str) -> Result<()> {
        clear_session(&self.home, id)
    }

    /// Make sure profile certs exist; for the Tauri-managed local server, ensure it is running.
    async fn prepare(&self, id: &str) -> Result<()> {
        let mut g = self.inner.lock().await;
        g.connections.ensure_profile(id)?;
        if g.connections.kind_of(id)? != ConnectionKind::Local {
            return Ok(());
        }
        let (_, port) = g.connections.endpoint_of(id)?;
        let fp = g.connections.fingerprint_of(id)?;
        // Only auto-start the client-managed local Avrora when this connection belongs to it.
        if !g.local.status().initialized {
            return Ok(());
        }
        let Ok(local_fp) = g.local.server_fingerprint() else {
            return Ok(());
        };
        if local_fp != fp {
            return Ok(());
        }
        g.local.start()?;
        let local_port = g.local.status().control_port;
        if local_port != port {
            return Err(CoreError::Connection(format!(
                "local Avrora is on :{local_port}, but this connection expects :{port}. \
Re-open via Initialize Local Database (or delete the stale connection)."
            )));
        }
        Ok(())
    }

    pub async fn auth_setup_begin(
        &self,
        id: &str,
        access_key: &str,
    ) -> Result<AuthSetupInfo> {
        self.prepare(id).await?;
        let mut g = self.inner.lock().await;
        g.connections.auth_setup_begin(id, access_key).await
    }

    pub async fn auth_setup_confirm(
        &self,
        id: &str,
        access_key: &str,
        totp_code: &str,
    ) -> Result<ConnectionSummary> {
        self.prepare(id).await?;
        let mut g = self.inner.lock().await;
        g.connections
            .auth_setup_confirm(&self.home, id, access_key, totp_code)
            .await
    }

    pub async fn auth_login(
        &self,
        id: &str,
        access_key: &str,
        totp_code: &str,
    ) -> Result<ConnectionSummary> {
        self.prepare(id).await?;
        let mut g = self.inner.lock().await;
        g.connections
            .auth_login(&self.home, id, access_key, totp_code)
            .await
    }

    pub async fn db_status(&self, id: &str) -> Result<DbLifecycle> {
        self.prepare(id).await?;
        let mut g = self.inner.lock().await;
        g.connections.db_status(&self.home, id).await
    }

    pub async fn db_create(
        &self,
        id: &str,
        usb_mount: &str,
        master_password: &str,
        with_demo: bool,
    ) -> Result<ConnectionSummary> {
        self.prepare(id).await?;
        let mut g = self.inner.lock().await;
        g.connections
            .db_create(&self.home, id, usb_mount, master_password, with_demo)
            .await
    }

    pub async fn unlock(
        &self,
        id: &str,
        usb_mount: &str,
        master_password: &str,
    ) -> Result<ConnectionSummary> {
        self.prepare(id).await?;
        let mut g = self.inner.lock().await;
        g.connections
            .unlock(&self.home, id, usb_mount, master_password)
            .await
    }

    pub async fn lock(&self, id: &str) -> Result<ConnectionSummary> {
        self.prepare(id).await?;
        let mut g = self.inner.lock().await;
        g.connections.lock(&self.home, id).await
    }

    pub async fn backup_create(
        &self,
        id: &str,
        backup_id: &str,
        include_rowstore: bool,
    ) -> Result<(String, u64)> {
        self.prepare(id).await?;
        let mut g = self.inner.lock().await;
        g.connections
            .backup_create(&self.home, id, backup_id, include_rowstore)
            .await
    }

    pub async fn backup_list(
        &self,
        id: &str,
    ) -> Result<Vec<avrora_proto::BackupListItem>> {
        self.prepare(id).await?;
        let mut g = self.inner.lock().await;
        g.connections.backup_list(&self.home, id).await
    }

    pub async fn backup_verify(
        &self,
        id: &str,
        backup_id: &str,
    ) -> Result<(u64, bool, Vec<String>)> {
        self.prepare(id).await?;
        let mut g = self.inner.lock().await;
        g.connections.backup_verify(&self.home, id, backup_id).await
    }

    pub async fn backup_restore(
        &self,
        id: &str,
        backup_id: &str,
        target_id: &str,
    ) -> Result<u64> {
        self.prepare(id).await?;
        let mut g = self.inner.lock().await;
        g.connections
            .backup_restore(&self.home, id, backup_id, target_id)
            .await
    }

    pub async fn backup_recover(&self, id: &str, target_id: &str) -> Result<u64> {
        self.prepare(id).await?;
        let mut g = self.inner.lock().await;
        g.connections.backup_recover(&self.home, id, target_id).await
    }

    pub async fn data(
        &self,
        id: &str,
        runtime_session: &str,
        request: DataRequest,
    ) -> Result<DataResponse> {
        self.prepare(id).await?;
        let mut g = self.inner.lock().await;
        g.connections
            .data(&self.home, id, runtime_session, request)
            .await
    }

    pub async fn remote_put(
        &self,
        id: &str,
        runtime_session: &str,
        path: &str,
        payload: &[u8],
        idempotency_key: Option<&str>,
    ) -> Result<DataResponse> {
        self.data(
            id,
            runtime_session,
            DataRequest::PutPath {
                path: path.into(),
                payload: payload.to_vec(),
                producer_id: None,
                idempotency_key: idempotency_key.map(str::to_string),
            },
        )
        .await
    }

    pub async fn remote_consume(
        &self,
        id: &str,
        runtime_session: &str,
        subscription_id: &str,
    ) -> Result<DataResponse> {
        self.data(
            id,
            runtime_session,
            DataRequest::Consume {
                subscription_id: subscription_id.into(),
            },
        )
        .await
    }

    pub async fn remote_ack(
        &self,
        id: &str,
        runtime_session: &str,
        subscription_id: &str,
        delivery_id: &str,
    ) -> Result<DataResponse> {
        self.data(
            id,
            runtime_session,
            DataRequest::Ack {
                subscription_id: subscription_id.into(),
                delivery_id: delivery_id.into(),
            },
        )
        .await
    }

    pub async fn security_status(&self, id: &str) -> Result<SecurityStatus> {
        // Best-effort prepare so status can refresh after app restart.
        let _ = self.prepare(id).await;
        let mut g = self.inner.lock().await;
        g.connections.security_status(&self.home, id).await
    }

    pub async fn list_usb_mounts(&self) -> Vec<String> {
        avrora_client::keypass::list_mounts()
            .into_iter()
            .map(|p| p.display().to_string())
            .collect()
    }
}
