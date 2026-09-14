//! Avrora Control Plane wire types, framing, and Phase-2 swap traits.

use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_FRAME: u32 = 1_048_576;
pub const SESSION_TTL_SECS: u64 = 15 * 60;

/// Deterministic error when plaintext `Unlock.master_key_hex` is rejected (ADR-022 / 7.6.4).
/// Production unlock is Phase 7 `ControlRequest::VaultUnlock` + session-bound `UnlockBlob`.
pub const LEGACY_UNLOCK_DISABLED: &str = "LegacyUnlockDisabled";

pub use dmc_protocol::UnlockBlob;
pub use dmc_protocol::BackupListItem;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("io: {0}")]
    Io(String),
    #[error("frame too large ({0} bytes)")]
    FrameTooLarge(u32),
    #[error("invalid frame")]
    InvalidFrame,
    #[error("{0}")]
    Protocol(String),
}

impl From<std::io::Error> for ProtoError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

impl From<serde_json::Error> for ProtoError {
    fn from(e: serde_json::Error) -> Self {
        Self::Protocol(e.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionCred {
    pub token: String,
    pub expires_unix: u64,
    pub device_id: String,
    /// Per-session AEAD key for UnlockBlob (hex). Client-only; never send to browser UI.
    pub unlock_binding_key_hex: String,
}

/// One-shot invite for first trusted connection. Never includes server private keys.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InviteV1 {
    pub version: u32,
    pub server: String,
    pub port: u16,
    pub bootstrap_token: String,
    pub ca_pem: String,
    pub server_fingerprint: String,
}

impl InviteV1 {
    pub const VERSION: u32 = 1;

    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.version != Self::VERSION {
            return Err(ProtoError::Protocol(format!(
                "unsupported invite version {}",
                self.version
            )));
        }
        if self.server.trim().is_empty() {
            return Err(ProtoError::Protocol("invite.server is empty".into()));
        }
        if self.port == 0 {
            return Err(ProtoError::Protocol("invite.port is invalid".into()));
        }
        if !self.bootstrap_token.starts_with("AVR-") {
            return Err(ProtoError::Protocol(
                "invite.bootstrap_token must start with AVR-".into(),
            ));
        }
        if !self.ca_pem.contains("BEGIN CERTIFICATE") {
            return Err(ProtoError::Protocol("invite.ca_pem is not a PEM cert".into()));
        }
        if self.server_fingerprint.len() != 64
            || !self
                .server_fingerprint
                .chars()
                .all(|c| c.is_ascii_hexdigit())
        {
            return Err(ProtoError::Protocol(
                "invite.server_fingerprint must be 64 hex chars (SHA-256)".into(),
            ));
        }
        Ok(())
    }

    pub fn endpoint(&self) -> String {
        format!("{}:{}", self.server, self.port)
    }
}

pub fn parse_invite(json: &str) -> Result<InviteV1, ProtoError> {
    let invite: InviteV1 = serde_json::from_str(json)?;
    invite.validate()?;
    Ok(invite)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", content = "body")]
pub enum ControlMsg {
    BootstrapBegin {
        token: String,
        device_id: String,
        public_key_hex: String,
    },
    BootstrapChallenge {
        nonce_hex: String,
    },
    BootstrapFinish {
        signature_hex: String,
    },
    BootstrapOk {
        device_id: String,
        client_cert_pem: String,
        client_key_pem: String,
        ca_cert_pem: String,
        server_fingerprint: String,
    },

    AuthSetupBegin {
        access_key: String,
    },
    AuthSetupBeginOk {
        totp_secret: String,
        otpauth_url: String,
        qr_png_base64: Option<String>,
    },
    AuthSetupConfirm {
        access_key: String,
        totp_code: String,
    },
    AuthLogin {
        access_key: String,
        totp_code: String,
    },
    AuthOk {
        token: String,
        expires_secs: u64,
        device_id: String,
        unlock_binding_key_hex: String,
    },

    DbStatus {
        session: String,
    },
    DbStatusOk {
        status: String,
        path: String,
        db_id: Option<String>,
    },
    DbCreate {
        session: String,
        with_demo: bool,
    },
    DbCreateOk {
        /// One-time master returned at DB create for client KeyPass wrap — not an unlock transport.
        master_key_hex: String,
        db_id: String,
    },
    /// Deprecated plaintext unlock (ADR-022 / Phase 7.6.4).
    ///
    /// **Do not use** in production. Core rejects this with [`LEGACY_UNLOCK_DISABLED`].
    /// Production path: client `KeyPassProvider` → `UnlockMaterial` → `UnlockBlob` →
    /// `dmc_protocol::ControlRequest::VaultUnlock`.
    ///
    /// Never convert `master_key_hex` → UnlockBlob on the server — that preserves the old boundary.
    #[deprecated(
        note = "plaintext master_key_hex unlock is disabled; use Phase 7 VaultUnlock / UnlockBlob"
    )]
    Unlock {
        session: String,
        master_key_hex: String,
    },
    /// Legacy response — unused once Unlock is disabled.
    #[deprecated(note = "legacy Unlock path disabled; see VaultUnlock")]
    UnlockOk {
        status: String,
    },
    /// Phase 7 vault unlock: session-bound UnlockBlob (ADR-022).
    VaultUnlock {
        session: String,
        blob: UnlockBlob,
    },
    VaultUnlockOk {
        status: String,
    },
    Lock {
        session: String,
    },
    LockOk {
        status: String,
    },

    /// Avrora vault backup (ADR-024-style ops; avrora-vault artifact format).
    BackupCreate {
        session: String,
        backup_id: String,
        #[serde(default)]
        include_rowstore: bool,
    },
    BackupCreateOk {
        backup_id: String,
        checkpoint_sequence: u64,
    },
    BackupVerify {
        session: String,
        backup_id: String,
    },
    BackupVerifyOk {
        backup_id: String,
        checkpoint_sequence: u64,
        valid: bool,
        errors: Vec<String>,
    },
    BackupList {
        session: String,
    },
    BackupListOk {
        items: Vec<BackupListItem>,
    },
    BackupRestore {
        session: String,
        backup_id: String,
        target_id: String,
    },
    BackupRestoreOk {
        backup_id: String,
        target_id: String,
        checkpoint_sequence: u64,
        vault_locked: bool,
        sessions_invalid: bool,
    },
    BackupRecover {
        session: String,
        target_id: String,
    },
    BackupRecoverOk {
        target_id: String,
        checkpoint_sequence: u64,
        state: String,
        vault_locked: bool,
        sessions_invalid: bool,
    },
    BackupStatus {
        session: String,
        target_id: String,
    },
    BackupStatusOk {
        target_id: String,
        state: String,
        checkpoint_sequence: u64,
        vault_locked: bool,
        sessions_invalid: bool,
    },

    Data {
        session: String,
        runtime_session: String,
        request: DataRequest,
    },
    DataOk {
        response: DataResponse,
    },
    DataError {
        code: String,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retry_at_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        event_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sequence: Option<u64>,
    },

    Error {
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", content = "args")]
pub enum DataRequest {
    OpenAdminSession,
    OpenUserSession {
        user_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_id: Option<String>,
    },
    PutPath {
        path: String,
        payload: Vec<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        producer_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idempotency_key: Option<String>,
    },
    DeletePath {
        path: String,
    },
    GetPath {
        path: String,
    },
    ListPaths {
        prefix: String,
    },
    CreateSubscription {
        stream_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        consumer_id: Option<String>,
    },
    Consume {
        subscription_id: String,
    },
    ConsumeBatch {
        subscription_id: String,
        max_events: u32,
        max_bytes: u64,
    },
    Ack {
        subscription_id: String,
        delivery_id: String,
    },
    AckBatch {
        subscription_id: String,
        delivery_ids: Vec<String>,
    },
    Replay {
        subscription_id: String,
        from_sequence: u64,
        limit: u32,
    },
    ListDlq {
        subscription_id: String,
    },
    ReadDlq {
        entry_id: String,
    },
    RetryDlq {
        entry_id: String,
    },
    DeleteDlq {
        entry_id: String,
    },
    ConsumerLag {
        subscription_id: String,
    },
    ConsumerMetrics,
    SetRetryPolicy {
        subscription_id: String,
        max_attempts: u32,
        initial_backoff_ms: u64,
        max_backoff_ms: u64,
        multiplier: u32,
    },
    SetConsumerPolicy {
        subscription_id: String,
        max_in_flight: u32,
        max_batch_events: u32,
        max_batch_bytes: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireDelivery {
    pub delivery_id: String,
    pub subscription_id: String,
    pub event_id: String,
    pub sequence: u64,
    pub attempt: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireDeliveredEvent {
    pub sequence: u64,
    pub event_id: String,
    pub path: String,
    pub payload: Vec<u8>,
    pub operation: String,
    pub delivery: WireDelivery,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireAckBatch {
    pub offset: u64,
    pub acked: Vec<String>,
    pub stale: Vec<String>,
    pub unknown: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WirePending {
    pub sequence: u64,
    pub attempt: u32,
    pub event_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireConsumerLag {
    pub subscription_id: String,
    pub journal_head: u64,
    pub offset: u64,
    pub lag_events: u64,
    pub pending: Option<WirePending>,
    pub dlq_count: u64,
    pub retry_backoff_until: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireConsumerMetrics {
    pub subscriptions: Vec<WireConsumerLag>,
    pub journal_head: u64,
    pub total_dlq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireDlqEntry {
    pub id: String,
    pub original_event_id: String,
    pub original_sequence: u64,
    pub original_path: String,
    pub subscription_id: String,
    pub attempts: u32,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "body")]
pub enum DataResponse {
    Session {
        runtime_session: String,
    },
    Put {
        event_id: String,
        sequence: u64,
        replay: bool,
    },
    Empty,
    Bytes {
        payload: Vec<u8>,
    },
    Paths {
        paths: Vec<String>,
    },
    Subscription {
        subscription_id: String,
    },
    Events {
        events: Vec<WireDeliveredEvent>,
    },
    Ack {
        offset: u64,
    },
    AckBatch {
        result: WireAckBatch,
    },
    DlqList {
        entries: Vec<WireDlqEntry>,
    },
    DlqEntry {
        entry: WireDlqEntry,
    },
    Lag {
        lag: WireConsumerLag,
    },
    Metrics {
        metrics: WireConsumerMetrics,
    },
}

pub fn encode_frame(msg: &ControlMsg) -> Result<Vec<u8>, ProtoError> {
    let body = serde_json::to_vec(msg)?;
    if body.len() > MAX_FRAME as usize {
        return Err(ProtoError::FrameTooLarge(body.len() as u32));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn decode_body(body: &[u8]) -> Result<ControlMsg, ProtoError> {
    Ok(serde_json::from_slice(body)?)
}

pub async fn write_msg<W: AsyncWrite + Unpin>(
    w: &mut W,
    msg: &ControlMsg,
) -> Result<(), ProtoError> {
    let frame = encode_frame(msg)?;
    w.write_all(&frame).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_msg<R: AsyncRead + Unpin>(r: &mut R) -> Result<ControlMsg, ProtoError> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf);
    if len == 0 || len > MAX_FRAME {
        return Err(ProtoError::FrameTooLarge(len));
    }
    let mut body = vec![0u8; len as usize];
    r.read_exact(&mut body).await?;
    decode_body(&body)
}

/// Length-prefixed JSON transport. Phase 2 can swap the impl.
pub trait ControlTransport: Send {
    fn request(
        &mut self,
        msg: ControlMsg,
    ) -> impl Future<Output = Result<ControlMsg, ProtoError>> + Send;
}

pub trait DeviceAuthenticator {
    fn device_id(&self) -> &str;
    fn sign(&self, challenge: &[u8]) -> Vec<u8>;
}

pub trait SessionManager {
    fn store(&mut self, cred: SessionCred);
    fn credential(&self) -> Option<&SessionCred>;
}

pub trait KeyPassProvider {
    fn load_from_mount(&self, mount: &Path) -> Result<(), ProtoError>;
}

pub trait UnlockProvider {
    fn unlock(&mut self, master: &[u8; 32]) -> impl Future<Output = Result<(), ProtoError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip() {
        let msg = ControlMsg::DbStatus {
            session: "tok".into(),
        };
        let frame = encode_frame(&msg).unwrap();
        assert_eq!(
            u32::from_be_bytes(frame[0..4].try_into().unwrap()) as usize,
            frame.len() - 4
        );
        let decoded = decode_body(&frame[4..]).unwrap();
        assert_eq!(decoded, msg);
    }

    #[tokio::test]
    #[allow(deprecated)]
    async fn async_write_read_roundtrip() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let msg = ControlMsg::UnlockOk {
            status: "unlocked".into(),
        };
        write_msg(&mut client, &msg).await.unwrap();
        let got = read_msg(&mut server).await.unwrap();
        assert_eq!(got, msg);
    }

    #[test]
    fn invite_v1_roundtrip_and_validation() {
        let invite = InviteV1 {
            version: 1,
            server: "db.example.com".into(),
            port: 7432,
            bootstrap_token: "AVR-ABCD-EFGH-IJKL-MNOP".into(),
            ca_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".into(),
            server_fingerprint: "a".repeat(64),
        };
        let json = serde_json::to_string(&invite).unwrap();
        let parsed = parse_invite(&json).unwrap();
        assert_eq!(parsed, invite);
        assert_eq!(parsed.endpoint(), "db.example.com:7432");

        let mut bad = invite.clone();
        bad.version = 2;
        assert!(parse_invite(&serde_json::to_string(&bad).unwrap()).is_err());
        bad = invite.clone();
        bad.bootstrap_token = "not-a-token".into();
        assert!(parse_invite(&serde_json::to_string(&bad).unwrap()).is_err());
        bad = invite.clone();
        bad.server_fingerprint = "xyz".into();
        assert!(parse_invite(&serde_json::to_string(&bad).unwrap()).is_err());
        assert!(json.contains("bootstrap_token"));
        assert!(!json.contains("PRIVATE KEY"));
    }

    #[test]
    fn frame_too_large_rejected() {
        let msg = ControlMsg::Error {
            message: "x".repeat((MAX_FRAME as usize) + 1),
        };
        assert!(matches!(
            encode_frame(&msg),
            Err(ProtoError::FrameTooLarge(_))
        ));
    }

    #[test]
    fn data_msg_roundtrip() {
        let msg = ControlMsg::Data {
            session: "tok".into(),
            runtime_session: "sess".into(),
            request: DataRequest::PutPath {
                path: "company/a".into(),
                payload: b"hi".to_vec(),
                producer_id: Some("dev".into()),
                idempotency_key: Some("k1".into()),
            },
        };
        let frame = encode_frame(&msg).unwrap();
        assert_eq!(decode_body(&frame[4..]).unwrap(), msg);
        let ok = ControlMsg::DataOk {
            response: DataResponse::Put {
                event_id: "e".into(),
                sequence: 7,
                replay: true,
            },
        };
        let frame = encode_frame(&ok).unwrap();
        assert_eq!(decode_body(&frame[4..]).unwrap(), ok);
    }
}
