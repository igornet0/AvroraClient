use serde::{Deserialize, Serialize};

use crate::connection::ConnectionSummary;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityStatus {
    pub connection: ConnectionSummary,
    pub device_id: String,
    pub enrolled: bool,
    pub session_active: bool,
    pub keypass_hint: String,
    pub db_status: String,
    pub master_unlocked: bool,
}
