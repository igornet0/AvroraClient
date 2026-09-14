use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionFile {
    pub token: String,
    pub expires_secs: u64,
    pub device_id: String,
    pub unlock_binding_key_hex: String,
}

use std::path::Path;

use crate::error::{CoreError, Result};

pub fn save_session(home: &Path, conn_id: &str, file: &SessionFile) -> Result<()> {
    let dir = home.join("sessions");
    avrora_client::ensure_dir(&dir).map_err(CoreError::io)?;
    let path = dir.join(format!("{conn_id}.json"));
    std::fs::write(
        path,
        serde_json::to_string_pretty(file).map_err(|e| CoreError::Other(e.to_string()))?,
    )
    .map_err(CoreError::io)?;
    Ok(())
}

pub fn load_session(home: &Path, conn_id: &str) -> Result<SessionFile> {
    let path = home.join("sessions").join(format!("{conn_id}.json"));
    let raw = std::fs::read_to_string(path).map_err(|_| CoreError::Auth("login required".into()))?;
    serde_json::from_str(&raw).map_err(|e| CoreError::Auth(e.to_string()))
}

pub fn clear_session(home: &Path, conn_id: &str) -> Result<()> {
    let path = home.join("sessions").join(format!("{conn_id}.json"));
    let _ = std::fs::remove_file(path);
    Ok(())
}
