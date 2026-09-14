//! Phase 7.7.7 — thin Tauri command wrappers over [`dmc_tauri::DmcBridge`].
//!
//! Commands live in this crate so `tauri::generate_handler!` can see them.
//! Business logic stays in `dmc-tauri` / `dmc-client`.

use dmc_tauri::{
    BackupCreateUi, BackupInfoUi, BackupRecoverUi, BackupRestoreUi, BackupStatusUi, BackupVerifyUi,
    ClientUiState, ConnectRequest, DiagnosticsUi, DmcBridge, FrontendError, QueryResult,
    SessionInfo, VaultStatusUi,
};
use tauri::State;

#[tauri::command]
pub fn dmc_default_socket() -> String {
    dmc_ipc::default_socket_path().display().to_string()
}

#[tauri::command]
pub async fn dmc_connect(
    bridge: State<'_, DmcBridge>,
    request: ConnectRequest,
) -> Result<ClientUiState, FrontendError> {
    bridge.connect(request).await
}

#[tauri::command]
pub async fn dmc_disconnect(bridge: State<'_, DmcBridge>) -> Result<ClientUiState, FrontendError> {
    bridge.disconnect().await
}

#[tauri::command]
pub async fn dmc_reconnect(bridge: State<'_, DmcBridge>) -> Result<ClientUiState, FrontendError> {
    bridge.reconnect().await
}

#[tauri::command]
pub async fn dmc_reconcile(bridge: State<'_, DmcBridge>) -> Result<ClientUiState, FrontendError> {
    bridge.reconcile().await
}

#[tauri::command]
pub async fn dmc_install_keypass(
    bridge: State<'_, DmcBridge>,
    dir: String,
) -> Result<(), FrontendError> {
    bridge.install_keypass_dir(dir).await
}

#[tauri::command]
pub async fn dmc_authenticate(
    bridge: State<'_, DmcBridge>,
    identity_name: String,
    password: String,
) -> Result<SessionInfo, FrontendError> {
    bridge.authenticate(identity_name, password).await
}

#[tauri::command]
pub async fn dmc_logout(bridge: State<'_, DmcBridge>) -> Result<ClientUiState, FrontendError> {
    bridge.logout().await
}

#[tauri::command]
pub async fn dmc_vault_status(
    bridge: State<'_, DmcBridge>,
) -> Result<VaultStatusUi, FrontendError> {
    bridge.vault_status().await
}

#[tauri::command]
pub async fn dmc_vault_unlock(
    bridge: State<'_, DmcBridge>,
    password: String,
) -> Result<VaultStatusUi, FrontendError> {
    bridge.vault_unlock(password).await
}

#[tauri::command]
pub async fn dmc_vault_lock(bridge: State<'_, DmcBridge>) -> Result<VaultStatusUi, FrontendError> {
    bridge.vault_lock().await
}

#[tauri::command]
pub async fn dmc_diagnostics(
    bridge: State<'_, DmcBridge>,
) -> Result<DiagnosticsUi, FrontendError> {
    bridge.diagnostics().await
}

#[tauri::command]
pub async fn dmc_sql_execute(
    bridge: State<'_, DmcBridge>,
    sql: String,
) -> Result<(), FrontendError> {
    bridge.sql_execute(sql).await
}

#[tauri::command]
pub async fn dmc_sql_query(
    bridge: State<'_, DmcBridge>,
    sql: String,
) -> Result<QueryResult, FrontendError> {
    bridge.sql_query(sql).await
}

#[tauri::command]
pub async fn dmc_client_state(
    bridge: State<'_, DmcBridge>,
) -> Result<ClientUiState, FrontendError> {
    Ok(bridge.client_state().await)
}

#[tauri::command]
pub async fn dmc_backup_create(
    bridge: State<'_, DmcBridge>,
    backup_id: String,
    include_rowstore: bool,
) -> Result<BackupCreateUi, FrontendError> {
    bridge.backup_create(backup_id, include_rowstore).await
}

#[tauri::command]
pub async fn dmc_backup_verify(
    bridge: State<'_, DmcBridge>,
    backup_id: String,
) -> Result<BackupVerifyUi, FrontendError> {
    bridge.backup_verify(backup_id).await
}

#[tauri::command]
pub async fn dmc_backup_list(
    bridge: State<'_, DmcBridge>,
) -> Result<Vec<BackupInfoUi>, FrontendError> {
    bridge.backup_list().await
}

#[tauri::command]
pub async fn dmc_backup_restore(
    bridge: State<'_, DmcBridge>,
    backup_id: String,
    target_id: String,
) -> Result<BackupRestoreUi, FrontendError> {
    bridge.backup_restore(backup_id, target_id).await
}

#[tauri::command]
pub async fn dmc_backup_recover(
    bridge: State<'_, DmcBridge>,
    target_id: String,
) -> Result<BackupRecoverUi, FrontendError> {
    bridge.backup_recover(target_id).await
}

#[tauri::command]
pub async fn dmc_backup_status(
    bridge: State<'_, DmcBridge>,
    target_id: String,
) -> Result<BackupStatusUi, FrontendError> {
    bridge.backup_status(target_id).await
}
