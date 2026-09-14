use std::collections::HashMap;
use std::path::{Path, PathBuf};

use avrora_client::identity::DeviceIdentity;
use avrora_client::keypass::wrap_and_save;
use avrora_client::transport::{ConnectOpts, ControlClient};
use avrora_proto::{ControlMsg, DataRequest, DataResponse, DeviceAuthenticator, InviteV1};
use dmc_vault::key::KeyMaterial;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::{CoreError, Result};
use crate::security::SecurityStatus;
use crate::session::{load_session, save_session, SessionFile};

pub type ConnectionId = String;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionKind {
    Local,
    Remote,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DbLifecycle {
    Empty,
    Locked,
    Unlocked,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionSummary {
    pub id: String,
    pub label: String,
    pub kind: ConnectionKind,
    pub endpoint: String,
    pub device_id: Option<String>,
    pub enrolled: bool,
    pub authenticated: bool,
    pub db_status: DbLifecycle,
    pub server_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSetupInfo {
    pub totp_secret: String,
    pub otpauth_url: String,
    pub qr_png_base64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConnectionRecord {
    id: String,
    label: String,
    kind: ConnectionKind,
    server: String,
    port: u16,
    server_fingerprint: String,
    profile_dir: String,
}

pub struct ConnectionStore {
    path: PathBuf,
    records: HashMap<String, ConnectionRecord>,
}

impl ConnectionStore {
    pub fn load(home: &Path) -> Result<Self> {
        let path = home.join("connections.json");
        let mut records = if path.is_file() {
            let raw = std::fs::read_to_string(&path).map_err(CoreError::io)?;
            let list: Vec<ConnectionRecord> =
                serde_json::from_str(&raw).map_err(|e| CoreError::Other(e.to_string()))?;
            list.into_iter().map(|r| (r.id.clone(), r)).collect()
        } else {
            HashMap::new()
        };
        let before = records.len();
        records.retain(|_, r| {
            PathBuf::from(&r.profile_dir)
                .join("certificates/client.crt")
                .is_file()
        });
        let store = Self { path, records };
        if store.records.len() != before {
            let _ = store.persist();
        }
        Ok(store)
    }

    pub fn prune_invalid(&mut self) {
        let before = self.records.len();
        self.records.retain(|_, r| {
            PathBuf::from(&r.profile_dir)
                .join("certificates/client.crt")
                .is_file()
        });
        if self.records.len() != before {
            let _ = self.persist();
        }
    }

    fn persist(&self) -> Result<()> {
        let list: Vec<_> = self.records.values().cloned().collect();
        std::fs::write(
            &self.path,
            serde_json::to_string_pretty(&list).map_err(|e| CoreError::Other(e.to_string()))?,
        )
        .map_err(CoreError::io)?;
        Ok(())
    }

    pub fn summaries(&self) -> Vec<ConnectionSummary> {
        self.records
            .values()
            .map(|r| self.summary_of(r, DbLifecycle::Unknown, false))
            .collect()
    }

    pub fn find_by_fingerprint(&self, fingerprint: &str) -> Option<ConnectionSummary> {
        self.records.values().find_map(|r| {
            if r.server_fingerprint == fingerprint {
                Some(self.summary_of(r, DbLifecycle::Unknown, false))
            } else {
                None
            }
        })
    }

    fn summary_of(
        &self,
        r: &ConnectionRecord,
        db_status: DbLifecycle,
        authenticated: bool,
    ) -> ConnectionSummary {
        let profile = PathBuf::from(&r.profile_dir);
        let enrolled = profile.join("certificates/client.crt").is_file();
        let device_id = DeviceIdentity::client_json(&profile)
            .ok()
            .map(|s| s.device_id);
        ConnectionSummary {
            id: r.id.clone(),
            label: r.label.clone(),
            kind: r.kind.clone(),
            endpoint: format!("{}:{}", r.server, r.port),
            device_id,
            enrolled,
            authenticated,
            db_status,
            server_fingerprint: r.server_fingerprint.clone(),
        }
    }

    pub async fn connect_with_invite(
        &mut self,
        home: &Path,
        invite: InviteV1,
    ) -> Result<ConnectionSummary> {
        let id = connection_id_for(&invite);
        let profile = home.join("profiles").join(&id);
        avrora_client::ensure_dir(&profile).map_err(CoreError::io)?;

        let need_bootstrap = !profile.join("certificates/client.crt").is_file();
        if need_bootstrap {
            bootstrap_device(&profile, &invite).await?;
        }

        let kind = if invite.server == "127.0.0.1" || invite.server == "localhost" {
            ConnectionKind::Local
        } else {
            ConnectionKind::Remote
        };
        let record = ConnectionRecord {
            id: id.clone(),
            label: invite.endpoint(),
            kind,
            server: invite.server.clone(),
            port: invite.port,
            server_fingerprint: invite.server_fingerprint.clone(),
            profile_dir: profile.display().to_string(),
        };
        self.records.insert(id.clone(), record.clone());
        self.persist()?;
        Ok(self.summary_of(&record, DbLifecycle::Unknown, false))
    }

    fn record(&self, id: &str) -> Result<&ConnectionRecord> {
        self.records
            .get(id)
            .ok_or_else(|| CoreError::Connection(format!("unknown connection {id}")))
    }

    pub fn kind_of(&self, id: &str) -> Result<ConnectionKind> {
        Ok(self.record(id)?.kind.clone())
    }

    pub fn fingerprint_of(&self, id: &str) -> Result<String> {
        Ok(self.record(id)?.server_fingerprint.clone())
    }

    pub fn endpoint_of(&self, id: &str) -> Result<(String, u16)> {
        let r = self.record(id)?;
        Ok((r.server.clone(), r.port))
    }

    pub(crate) fn ensure_profile(&self, id: &str) -> Result<()> {
        let r = self.record(id)?;
        let cert = PathBuf::from(&r.profile_dir).join("certificates/client.crt");
        let key = PathBuf::from(&r.profile_dir).join("certificates/client.key");
        let ca = PathBuf::from(&r.profile_dir).join("certificates/ca.crt");
        if !cert.is_file() || !key.is_file() || !ca.is_file() {
            return Err(CoreError::Connection(format!(
                "client TLS profile missing under {} (re-connect / bootstrap again)",
                r.profile_dir
            )));
        }
        Ok(())
    }

    async fn mtls(&self, id: &str) -> Result<ControlClient> {
        self.ensure_profile(id)?;
        let r = self.record(id)?;
        ControlClient::connect_config(&ConnectOpts {
            host: r.server.clone(),
            port: r.port,
            home: PathBuf::from(&r.profile_dir),
            tofu: false,
            expected_fingerprint: None,
        })
        .map_err(|e| {
            CoreError::Connection(format!(
                "mTLS config for {} ({}:{}): {e}",
                r.profile_dir, r.server, r.port
            ))
        })
    }

    pub async fn auth_setup_begin(&mut self, id: &str, access_key: &str) -> Result<AuthSetupInfo> {
        let mut c = self.mtls(id).await?;
        let reply = c
            .roundtrip(ControlMsg::AuthSetupBegin {
                access_key: access_key.to_string(),
            })
            .await
            .map_err(|e| CoreError::Auth(format!("control plane unreachable: {e}")))?;
        match reply {
            ControlMsg::AuthSetupBeginOk {
                totp_secret,
                otpauth_url,
                qr_png_base64,
            } => Ok(AuthSetupInfo {
                totp_secret,
                otpauth_url,
                qr_png_base64,
            }),
            ControlMsg::Error { message } => Err(CoreError::Auth(message)),
            other => Err(CoreError::Auth(format!("{other:?}"))),
        }
    }

    pub async fn auth_setup_confirm(
        &mut self,
        home: &Path,
        id: &str,
        access_key: &str,
        totp_code: &str,
    ) -> Result<ConnectionSummary> {
        let mut c = self.mtls(id).await?;
        let reply = c
            .roundtrip(ControlMsg::AuthSetupConfirm {
                access_key: access_key.to_string(),
                totp_code: totp_code.to_string(),
            })
            .await
            .map_err(|e| CoreError::Auth(format!("control plane unreachable: {e}")))?;
        self.store_auth(home, id, reply).await
    }

    pub async fn auth_login(
        &mut self,
        home: &Path,
        id: &str,
        access_key: &str,
        totp_code: &str,
    ) -> Result<ConnectionSummary> {
        let mut c = self.mtls(id).await?;
        let reply = c
            .roundtrip(ControlMsg::AuthLogin {
                access_key: access_key.to_string(),
                totp_code: totp_code.to_string(),
            })
            .await
            .map_err(|e| CoreError::Auth(format!("control plane unreachable: {e}")))?;
        self.store_auth(home, id, reply).await
    }

    async fn store_auth(
        &self,
        home: &Path,
        id: &str,
        reply: ControlMsg,
    ) -> Result<ConnectionSummary> {
        match reply {
            ControlMsg::AuthOk {
                token,
                expires_secs,
                device_id,
                unlock_binding_key_hex,
            } => {
                save_session(
                    home,
                    id,
                    &SessionFile {
                        token,
                        expires_secs,
                        device_id,
                        unlock_binding_key_hex,
                    },
                )?;
                let r = self.record(id)?;
                Ok(self.summary_of(r, DbLifecycle::Unknown, true))
            }
            ControlMsg::Error { message } => Err(CoreError::Auth(message)),
            other => Err(CoreError::Auth(format!("{other:?}"))),
        }
    }

    pub async fn db_status(&mut self, home: &Path, id: &str) -> Result<DbLifecycle> {
        let session = load_session(home, id)?.token;
        let mut c = self.mtls(id).await?;
        let reply = c
            .roundtrip(ControlMsg::DbStatus { session })
            .await
            .map_err(|e| CoreError::Connection(e.to_string()))?;
        match reply {
            ControlMsg::DbStatusOk { status, .. } => Ok(parse_db_status(&status)),
            ControlMsg::Error { message } => Err(CoreError::Connection(message)),
            other => Err(CoreError::Connection(format!("{other:?}"))),
        }
    }

    pub async fn db_create(
        &mut self,
        home: &Path,
        id: &str,
        usb_mount: &str,
        master_password: &str,
        with_demo: bool,
    ) -> Result<ConnectionSummary> {
        let session = load_session(home, id)?.token;
        let mut c = self.mtls(id).await?;
        let reply = c
            .roundtrip(ControlMsg::DbCreate {
                session,
                with_demo,
            })
            .await
            .map_err(|e| CoreError::Connection(e.to_string()))?;
        let ControlMsg::DbCreateOk {
            mut master_key_hex,
            db_id,
        } = reply
        else {
            return match reply {
                ControlMsg::Error { message } => Err(CoreError::Connection(message)),
                other => Err(CoreError::Connection(format!("{other:?}"))),
            };
        };
        let master = KeyMaterial::from_hex(&master_key_hex)
            .map_err(|e| CoreError::Connection(e.to_string()))?;
        master_key_hex.zeroize();
        let profile = PathBuf::from(&self.record(id)?.profile_dir);
        wrap_and_save(
            Path::new(usb_mount),
            Some(&profile.join("keypass")),
            &master,
            master_password,
            &db_id,
        )
        .map_err(CoreError::Connection)?;
        let r = self.record(id)?;
        Ok(self.summary_of(r, DbLifecycle::Unlocked, true))
    }

    /// KeyPass → UnlockBlob → VaultUnlock (Phase 7 / ADR-022).
    pub async fn unlock(
        &mut self,
        home: &Path,
        id: &str,
        usb_mount: &str,
        master_password: &str,
    ) -> Result<ConnectionSummary> {
        let session = load_session(home, id)?;
        let mut c = self.mtls(id).await?;
        let db_id = match c
            .roundtrip(ControlMsg::DbStatus {
                session: session.token.clone(),
            })
            .await
            .map_err(|e| CoreError::Connection(e.to_string()))?
        {
            ControlMsg::DbStatusOk { db_id, .. } => db_id,
            ControlMsg::Error { message } => return Err(CoreError::Connection(message)),
            other => return Err(CoreError::Connection(format!("{other:?}"))),
        };
        avrora_client::vault::vault_unlock(
            &mut c,
            &session.token,
            &session.unlock_binding_key_hex,
            Path::new(usb_mount),
            master_password,
            db_id.as_deref(),
        )
        .await
        .map_err(CoreError::Connection)?;
        let r = self.record(id)?;
        Ok(self.summary_of(r, DbLifecycle::Unlocked, true))
    }

    pub async fn lock(&mut self, home: &Path, id: &str) -> Result<ConnectionSummary> {
        let session = load_session(home, id)?.token;
        let mut c = self.mtls(id).await?;
        let reply = c
            .roundtrip(ControlMsg::Lock { session })
            .await
            .map_err(|e| CoreError::Connection(e.to_string()))?;
        match reply {
            ControlMsg::LockOk { .. } => {
                let r = self.record(id)?;
                Ok(self.summary_of(r, DbLifecycle::Locked, true))
            }
            ControlMsg::Error { message } => Err(CoreError::Connection(message)),
            other => Err(CoreError::Connection(format!("{other:?}"))),
        }
    }

    pub async fn backup_create(
        &mut self,
        home: &Path,
        id: &str,
        backup_id: &str,
        include_rowstore: bool,
    ) -> Result<(String, u64)> {
        let session = load_session(home, id)?.token;
        let mut c = self.mtls(id).await?;
        let reply = c
            .roundtrip(ControlMsg::BackupCreate {
                session,
                backup_id: backup_id.to_string(),
                include_rowstore,
            })
            .await
            .map_err(|e| CoreError::Connection(e.to_string()))?;
        match reply {
            ControlMsg::BackupCreateOk {
                backup_id,
                checkpoint_sequence,
            } => Ok((backup_id, checkpoint_sequence)),
            ControlMsg::Error { message } => Err(CoreError::Connection(message)),
            other => Err(CoreError::Connection(format!("{other:?}"))),
        }
    }

    pub async fn backup_list(
        &mut self,
        home: &Path,
        id: &str,
    ) -> Result<Vec<avrora_proto::BackupListItem>> {
        let session = load_session(home, id)?.token;
        let mut c = self.mtls(id).await?;
        match c
            .roundtrip(ControlMsg::BackupList { session })
            .await
            .map_err(|e| CoreError::Connection(e.to_string()))?
        {
            ControlMsg::BackupListOk { items } => Ok(items),
            ControlMsg::Error { message } => Err(CoreError::Connection(message)),
            other => Err(CoreError::Connection(format!("{other:?}"))),
        }
    }

    pub async fn backup_verify(
        &mut self,
        home: &Path,
        id: &str,
        backup_id: &str,
    ) -> Result<(u64, bool, Vec<String>)> {
        let session = load_session(home, id)?.token;
        let mut c = self.mtls(id).await?;
        match c
            .roundtrip(ControlMsg::BackupVerify {
                session,
                backup_id: backup_id.to_string(),
            })
            .await
            .map_err(|e| CoreError::Connection(e.to_string()))?
        {
            ControlMsg::BackupVerifyOk {
                checkpoint_sequence,
                valid,
                errors,
                ..
            } => Ok((checkpoint_sequence, valid, errors)),
            ControlMsg::Error { message } => Err(CoreError::Connection(message)),
            other => Err(CoreError::Connection(format!("{other:?}"))),
        }
    }

    pub async fn backup_restore(
        &mut self,
        home: &Path,
        id: &str,
        backup_id: &str,
        target_id: &str,
    ) -> Result<u64> {
        let session = load_session(home, id)?.token;
        let mut c = self.mtls(id).await?;
        match c
            .roundtrip(ControlMsg::BackupRestore {
                session,
                backup_id: backup_id.to_string(),
                target_id: target_id.to_string(),
            })
            .await
            .map_err(|e| CoreError::Connection(e.to_string()))?
        {
            ControlMsg::BackupRestoreOk {
                checkpoint_sequence,
                ..
            } => Ok(checkpoint_sequence),
            ControlMsg::Error { message } => Err(CoreError::Connection(message)),
            other => Err(CoreError::Connection(format!("{other:?}"))),
        }
    }

    pub async fn backup_recover(
        &mut self,
        home: &Path,
        id: &str,
        target_id: &str,
    ) -> Result<u64> {
        let session = load_session(home, id)?.token;
        let mut c = self.mtls(id).await?;
        match c
            .roundtrip(ControlMsg::BackupRecover {
                session,
                target_id: target_id.to_string(),
            })
            .await
            .map_err(|e| CoreError::Connection(e.to_string()))?
        {
            ControlMsg::BackupRecoverOk {
                checkpoint_sequence,
                ..
            } => Ok(checkpoint_sequence),
            ControlMsg::Error { message } => Err(CoreError::Connection(message)),
            other => Err(CoreError::Connection(format!("{other:?}"))),
        }
    }

    pub async fn data(
        &mut self,
        home: &Path,
        id: &str,
        runtime_session: &str,
        request: DataRequest,
    ) -> Result<DataResponse> {
        let session = load_session(home, id)?.token;
        let mut c = self.mtls(id).await?;
        let reply = c
            .roundtrip(ControlMsg::Data {
                session,
                runtime_session: runtime_session.to_string(),
                request,
            })
            .await
            .map_err(|e| CoreError::Connection(e.to_string()))?;
        match reply {
            ControlMsg::DataOk { response } => Ok(response),
            ControlMsg::DataError { code, message, .. } => {
                Err(CoreError::Connection(format!("{code}: {message}")))
            }
            ControlMsg::Error { message } => Err(CoreError::Connection(message)),
            other => Err(CoreError::Connection(format!("{other:?}"))),
        }
    }

    pub async fn security_status(&mut self, home: &Path, id: &str) -> Result<SecurityStatus> {
        let r = self.record(id)?.clone();
        let session_active = load_session(home, id).is_ok();
        let db_status = if session_active {
            self.db_status(home, id).await.unwrap_or(DbLifecycle::Unknown)
        } else {
            DbLifecycle::Unknown
        };
        let profile = PathBuf::from(&r.profile_dir);
        let device_id = DeviceIdentity::client_json(&profile)
            .map(|s| s.device_id)
            .unwrap_or_default();
        let enrolled = profile.join("certificates/client.crt").is_file();
        let keypass_hint = if profile.join("keypass").join("keypass.json").is_file() {
            "local KeyPass mirror present".into()
        } else {
            "insert USB KeyPass".into()
        };
        Ok(SecurityStatus {
            connection: self.summary_of(&r, db_status.clone(), session_active),
            device_id,
            enrolled,
            session_active,
            keypass_hint,
            db_status: format!("{db_status:?}").to_lowercase(),
            master_unlocked: matches!(db_status, DbLifecycle::Unlocked),
        })
    }
}

async fn bootstrap_device(profile: &Path, invite: &InviteV1) -> Result<()> {
    let id = DeviceIdentity::init(profile).map_err(CoreError::Connection)?;
    let c = ControlClient::connect_config(&ConnectOpts {
        host: invite.server.clone(),
        port: invite.port,
        home: profile.to_path_buf(),
        tofu: true,
        expected_fingerprint: Some(invite.server_fingerprint.clone()),
    })
    .map_err(CoreError::Connection)?;
    let mut live = c.open().await.map_err(|e| CoreError::Connection(e.to_string()))?;
    let begin = live
        .request(ControlMsg::BootstrapBegin {
            token: invite.bootstrap_token.clone(),
            device_id: id.device_id().to_string(),
            public_key_hex: id.public_key_hex(),
        })
        .await
        .map_err(|e| CoreError::Connection(e.to_string()))?;
    let ControlMsg::BootstrapChallenge { nonce_hex } = begin else {
        return Err(fail_msg(begin));
    };
    let nonce = hex::decode(&nonce_hex).map_err(|e| CoreError::Connection(e.to_string()))?;
    let done = live
        .request(ControlMsg::BootstrapFinish {
            signature_hex: hex::encode(id.sign(&nonce)),
        })
        .await
        .map_err(|e| CoreError::Connection(e.to_string()))?;
    let ControlMsg::BootstrapOk {
        client_cert_pem,
        client_key_pem,
        ca_cert_pem,
        server_fingerprint,
        ..
    } = done
    else {
        return Err(fail_msg(done));
    };
    if server_fingerprint != invite.server_fingerprint {
        return Err(CoreError::Connection(
            "server fingerprint mismatch after bootstrap".into(),
        ));
    }
    DeviceIdentity::save_bootstrap(
        profile,
        &invite.endpoint(),
        &server_fingerprint,
        &client_cert_pem,
        &client_key_pem,
        &ca_cert_pem,
    )
    .map_err(CoreError::Connection)?;
    Ok(())
}

fn fail_msg(msg: ControlMsg) -> CoreError {
    match msg {
        ControlMsg::Error { message } => CoreError::Connection(message),
        other => CoreError::Connection(format!("{other:?}")),
    }
}

fn connection_id_for(invite: &InviteV1) -> String {
    let raw = format!(
        "{}:{}:{}",
        invite.server, invite.port, invite.server_fingerprint
    );
    format!("conn_{}", &hex::encode(sha2::Sha256::digest(raw.as_bytes()))[..16])
}

fn parse_db_status(s: &str) -> DbLifecycle {
    match s {
        "empty" => DbLifecycle::Empty,
        "locked" => DbLifecycle::Locked,
        "unlocked" => DbLifecycle::Unlocked,
        _ => DbLifecycle::Unknown,
    }
}

use sha2::Digest;
