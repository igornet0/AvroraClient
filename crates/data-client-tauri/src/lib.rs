use data_client_core::{
    AuthSetupInfo, ClientCore, ConnectionSummary, DbLifecycle, InviteV1, LocalServerStatus,
    SecurityStatus,
};
use tauri::State;

fn err(e: impl ToString) -> String {
    e.to_string()
}

#[tauri::command]
async fn list_connections(core: State<'_, ClientCore>) -> Result<Vec<ConnectionSummary>, String> {
    Ok(core.list_connections().await)
}

#[tauri::command]
async fn local_status(core: State<'_, ClientCore>) -> Result<LocalServerStatus, String> {
    Ok(core.local_status().await)
}

#[tauri::command]
async fn local_init(core: State<'_, ClientCore>, control_port: u16) -> Result<InviteV1, String> {
    core.local_init(control_port).await.map_err(err)
}

#[tauri::command]
async fn local_start(core: State<'_, ClientCore>) -> Result<(), String> {
    core.local_start().await.map_err(err)
}

#[tauri::command]
async fn local_stop(core: State<'_, ClientCore>) -> Result<(), String> {
    core.local_stop().await.map_err(err)
}

#[tauri::command]
async fn local_invite(core: State<'_, ClientCore>) -> Result<InviteV1, String> {
    core.local_invite().await.map_err(err)
}

#[tauri::command]
async fn local_connect(core: State<'_, ClientCore>) -> Result<ConnectionSummary, String> {
    core.local_connect().await.map_err(err)
}

#[tauri::command]
fn preview_invite(json: String) -> Result<InviteV1, String> {
    ClientCore::preview_invite(&json).map_err(err)
}

#[tauri::command]
async fn connect_with_invite(
    core: State<'_, ClientCore>,
    json: String,
) -> Result<ConnectionSummary, String> {
    core.connect_with_invite(&json).await.map_err(err)
}

#[tauri::command]
async fn disconnect(core: State<'_, ClientCore>, id: String) -> Result<(), String> {
    core.disconnect(&id).await.map_err(err)
}

#[tauri::command]
async fn auth_setup_begin(
    core: State<'_, ClientCore>,
    id: String,
    access_key: String,
) -> Result<AuthSetupInfo, String> {
    core.auth_setup_begin(&id, &access_key)
        .await
        .map_err(err)
}

#[tauri::command]
async fn auth_setup_confirm(
    core: State<'_, ClientCore>,
    id: String,
    access_key: String,
    totp_code: String,
) -> Result<ConnectionSummary, String> {
    core.auth_setup_confirm(&id, &access_key, &totp_code)
        .await
        .map_err(err)
}

#[tauri::command]
async fn auth_login(
    core: State<'_, ClientCore>,
    id: String,
    access_key: String,
    totp_code: String,
) -> Result<ConnectionSummary, String> {
    core.auth_login(&id, &access_key, &totp_code)
        .await
        .map_err(err)
}

#[tauri::command]
async fn db_status(core: State<'_, ClientCore>, id: String) -> Result<DbLifecycle, String> {
    core.db_status(&id).await.map_err(err)
}

#[tauri::command]
async fn db_create(
    core: State<'_, ClientCore>,
    id: String,
    usb_mount: String,
    master_password: String,
    with_demo: bool,
) -> Result<ConnectionSummary, String> {
    core.db_create(&id, &usb_mount, &master_password, with_demo)
        .await
        .map_err(err)
}

#[tauri::command]
async fn unlock(
    core: State<'_, ClientCore>,
    id: String,
    usb_mount: String,
    master_password: String,
) -> Result<ConnectionSummary, String> {
    core.unlock(&id, &usb_mount, &master_password)
        .await
        .map_err(err)
}

#[tauri::command]
async fn lock(core: State<'_, ClientCore>, id: String) -> Result<ConnectionSummary, String> {
    core.lock(&id).await.map_err(err)
}

#[tauri::command]
async fn security_status(
    core: State<'_, ClientCore>,
    id: String,
) -> Result<SecurityStatus, String> {
    core.security_status(&id).await.map_err(err)
}

#[tauri::command]
async fn list_usb_mounts(core: State<'_, ClientCore>) -> Result<Vec<String>, String> {
    Ok(core.list_usb_mounts().await)
}

#[tauri::command]
fn read_text_file(path: String) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(err)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let home = avrora_client::default_home();
    let core = ClientCore::open(home).expect("open Avrora client home");
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(core)
        .invoke_handler(tauri::generate_handler![
            list_connections,
            local_status,
            local_init,
            local_start,
            local_stop,
            local_invite,
            local_connect,
            preview_invite,
            connect_with_invite,
            disconnect,
            auth_setup_begin,
            auth_setup_confirm,
            auth_login,
            db_status,
            db_create,
            unlock,
            lock,
            security_status,
            list_usb_mounts,
            read_text_file,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Avrora client");
}
