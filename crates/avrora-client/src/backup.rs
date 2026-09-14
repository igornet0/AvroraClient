//! Backup operations over Avrora control plane.

use avrora_proto::ControlMsg;

use crate::transport::ControlClient;

pub async fn backup_create(
    client: &mut ControlClient,
    session_token: &str,
    backup_id: &str,
    include_rowstore: bool,
) -> Result<(String, u64), String> {
    let reply = client
        .roundtrip(ControlMsg::BackupCreate {
            session: session_token.to_string(),
            backup_id: backup_id.to_string(),
            include_rowstore,
        })
        .await
        .map_err(|e| e.to_string())?;
    match reply {
        ControlMsg::BackupCreateOk {
            backup_id,
            checkpoint_sequence,
        } => Ok((backup_id, checkpoint_sequence)),
        ControlMsg::Error { message } => Err(message),
        other => Err(format!("{other:?}")),
    }
}

pub async fn backup_verify(
    client: &mut ControlClient,
    session_token: &str,
    backup_id: &str,
) -> Result<(u64, bool, Vec<String>), String> {
    let reply = client
        .roundtrip(ControlMsg::BackupVerify {
            session: session_token.to_string(),
            backup_id: backup_id.to_string(),
        })
        .await
        .map_err(|e| e.to_string())?;
    match reply {
        ControlMsg::BackupVerifyOk {
            checkpoint_sequence,
            valid,
            errors,
            ..
        } => Ok((checkpoint_sequence, valid, errors)),
        ControlMsg::Error { message } => Err(message),
        other => Err(format!("{other:?}")),
    }
}

pub async fn backup_list(
    client: &mut ControlClient,
    session_token: &str,
) -> Result<Vec<avrora_proto::BackupListItem>, String> {
    let reply = client
        .roundtrip(ControlMsg::BackupList {
            session: session_token.to_string(),
        })
        .await
        .map_err(|e| e.to_string())?;
    match reply {
        ControlMsg::BackupListOk { items } => Ok(items),
        ControlMsg::Error { message } => Err(message),
        other => Err(format!("{other:?}")),
    }
}

pub async fn backup_restore(
    client: &mut ControlClient,
    session_token: &str,
    backup_id: &str,
    target_id: &str,
) -> Result<u64, String> {
    let reply = client
        .roundtrip(ControlMsg::BackupRestore {
            session: session_token.to_string(),
            backup_id: backup_id.to_string(),
            target_id: target_id.to_string(),
        })
        .await
        .map_err(|e| e.to_string())?;
    match reply {
        ControlMsg::BackupRestoreOk {
            checkpoint_sequence, ..
        } => Ok(checkpoint_sequence),
        ControlMsg::Error { message } => Err(message),
        other => Err(format!("{other:?}")),
    }
}

pub async fn backup_recover(
    client: &mut ControlClient,
    session_token: &str,
    target_id: &str,
) -> Result<u64, String> {
    let reply = client
        .roundtrip(ControlMsg::BackupRecover {
            session: session_token.to_string(),
            target_id: target_id.to_string(),
        })
        .await
        .map_err(|e| e.to_string())?;
    match reply {
        ControlMsg::BackupRecoverOk {
            checkpoint_sequence, ..
        } => Ok(checkpoint_sequence),
        ControlMsg::Error { message } => Err(message),
        other => Err(format!("{other:?}")),
    }
}

pub async fn backup_status(
    client: &mut ControlClient,
    session_token: &str,
    target_id: &str,
) -> Result<(String, u64), String> {
    let reply = client
        .roundtrip(ControlMsg::BackupStatus {
            session: session_token.to_string(),
            target_id: target_id.to_string(),
        })
        .await
        .map_err(|e| e.to_string())?;
    match reply {
        ControlMsg::BackupStatusOk {
            state,
            checkpoint_sequence,
            ..
        } => Ok((state, checkpoint_sequence)),
        ControlMsg::Error { message } => Err(message),
        other => Err(format!("{other:?}")),
    }
}
