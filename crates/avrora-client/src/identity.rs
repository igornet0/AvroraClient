use std::path::{Path, PathBuf};

use avrora_proto::DeviceAuthenticator;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};

use crate::ensure_dir;

#[derive(Clone)]
pub struct DeviceIdentity {
    pub device_id: String,
    signing: SigningKey,
}

#[derive(Serialize, Deserialize)]
struct ClientJson {
    server: Option<String>,
    device_id: String,
    server_fingerprint: Option<String>,
}

impl DeviceIdentity {
    pub fn path(home: &Path) -> PathBuf {
        home.to_path_buf()
    }

    pub fn init(home: &Path) -> Result<Self, String> {
        ensure_dir(home).map_err(|e| e.to_string())?;
        ensure_dir(&home.join("certificates")).map_err(|e| e.to_string())?;
        if home.join("identity.key").is_file() {
            return Self::load(home);
        }
        let signing = SigningKey::generate(&mut OsRng);
        let verifying: VerifyingKey = signing.verifying_key();
        let device_id = format!("dev_{}", hex::encode(&verifying.to_bytes()[..8]));
        write_secret(home.join("identity.key"), signing.to_bytes().as_slice())?;
        std::fs::write(home.join("identity.pub"), hex::encode(verifying.to_bytes()))
            .map_err(|e| e.to_string())?;
        let cfg = ClientJson {
            server: None,
            device_id: device_id.clone(),
            server_fingerprint: None,
        };
        std::fs::write(
            home.join("client.json"),
            serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        Ok(Self { device_id, signing })
    }

    pub fn load(home: &Path) -> Result<Self, String> {
        let raw = std::fs::read(home.join("identity.key")).map_err(|e| e.to_string())?;
        if raw.len() != 32 {
            return Err("identity.key must be 32 bytes".into());
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&raw);
        let signing = SigningKey::from_bytes(&bytes);
        let cfg: ClientJson = serde_json::from_str(
            &std::fs::read_to_string(home.join("client.json")).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        Ok(Self {
            device_id: cfg.device_id,
            signing,
        })
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signing.verifying_key().to_bytes())
    }

    pub fn save_bootstrap(
        home: &Path,
        server: &str,
        fingerprint: &str,
        client_cert_pem: &str,
        client_key_pem: &str,
        ca_cert_pem: &str,
    ) -> Result<(), String> {
        let mut cfg: ClientJson = serde_json::from_str(
            &std::fs::read_to_string(home.join("client.json")).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        cfg.server = Some(server.to_string());
        cfg.server_fingerprint = Some(fingerprint.to_string());
        std::fs::write(
            home.join("client.json"),
            serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let certs = home.join("certificates");
        ensure_dir(&certs).map_err(|e| e.to_string())?;
        std::fs::write(certs.join("client.crt"), client_cert_pem).map_err(|e| e.to_string())?;
        write_secret(certs.join("client.key"), client_key_pem.as_bytes())?;
        std::fs::write(certs.join("ca.crt"), ca_cert_pem).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn client_json(home: &Path) -> Result<ClientState, String> {
        let cfg: ClientJson = serde_json::from_str(
            &std::fs::read_to_string(home.join("client.json")).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        Ok(ClientState {
            server: cfg.server,
            device_id: cfg.device_id,
            server_fingerprint: cfg.server_fingerprint,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ClientState {
    pub server: Option<String>,
    pub device_id: String,
    pub server_fingerprint: Option<String>,
}

impl DeviceAuthenticator for DeviceIdentity {
    fn device_id(&self) -> &str {
        &self.device_id
    }

    fn sign(&self, challenge: &[u8]) -> Vec<u8> {
        self.signing.sign(challenge).to_bytes().to_vec()
    }
}

fn write_secret(path: PathBuf, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(&path, bytes).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}
