//! Phase 7 vault unlock over Avrora control plane.

use std::path::Path;

use avrora_proto::ControlMsg;

use crate::keypass::unwrap_master;
use crate::transport::ControlClient;
use crate::unlock_blob::{create_unlock_blob, parse_binding_key_hex};

pub async fn vault_unlock(
    client: &mut ControlClient,
    session_token: &str,
    unlock_binding_key_hex: &str,
    usb_mount: &Path,
    master_password: &str,
    expected_db_id: Option<&str>,
) -> Result<(), String> {
    let binding = parse_binding_key_hex(unlock_binding_key_hex)?;
    let master = unwrap_master(usb_mount, master_password, expected_db_id)?;
    let material = *master.as_bytes();
    let blob = create_unlock_blob(session_token, &binding, &material)?;
    drop(master);
    let reply = client
        .roundtrip(ControlMsg::VaultUnlock {
            session: session_token.to_string(),
            blob,
        })
        .await
        .map_err(|e| e.to_string())?;
    match reply {
        ControlMsg::VaultUnlockOk { status } => {
            if status == "unlocked" {
                Ok(())
            } else {
                Err(format!("unexpected vault status: {status}"))
            }
        }
        ControlMsg::Error { message } => Err(message),
        other => Err(format!("{other:?}")),
    }
}

/// Optional db_id from control plane before unlock (KeyPass db binding).
pub async fn vault_unlock_with_status(
    client: &mut ControlClient,
    session_token: &str,
    unlock_binding_key_hex: &str,
    usb_mount: &Path,
    master_password: &str,
) -> Result<(), String> {
    let db_id = match client
        .roundtrip(ControlMsg::DbStatus {
            session: session_token.to_string(),
        })
        .await
        .map_err(|e| e.to_string())?
    {
        ControlMsg::DbStatusOk { db_id, .. } => db_id,
        ControlMsg::Error { message } => return Err(message),
        other => return Err(format!("{other:?}")),
    };
    vault_unlock(
        client,
        session_token,
        unlock_binding_key_hex,
        usb_mount,
        master_password,
        db_id.as_deref(),
    )
    .await
}
