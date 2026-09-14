//! End-to-end: DataModelCore init → Invite → ClientCore enroll → 2FA → create → lock → unlock.

use std::net::SocketAddr;

use data_client_core::{ClientCore, ConnectionKind, DbLifecycle};
use dmc_core::control;
use dmc_core::control::sessions::ControlSessions;
use dmc_core::runtime::{DbStatus, Runtime};
use dmc_security::{AuthManager, ISSUER, UI_OPERATOR, ui_auth_path};
use totp_rs::{Builder, Secret};

#[tokio::test]
async fn init_setup_db_and_client_connect() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("store.dbs.json");
    let control_dir = dir.path().join("control");
    let client_home = dir.path().join("client-home");
    let usb = dir.path().join("usb-keypass");
    std::fs::create_dir_all(&usb).unwrap();

    // 1) Core: initialize control plane (TLS + one-shot bootstrap token)
    let init = control::init_control_for_host(&control_dir, "127.0.0.1").unwrap();
    assert!(init.token.starts_with("AVR-"));
    assert!(control_dir.join("tls/server.crt").is_file());

    // 2) Core: bind empty vault + control plane
    let rt = Runtime::at_path(&db_path);
    assert_eq!(rt.status().await, DbStatus::Empty);
    let auth = AuthManager::open(ui_auth_path(&db_path));
    let (addr, serve) = control::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        control_dir.clone(),
        rt.clone(),
        auth,
        ControlSessions::new(),
    )
    .await
    .unwrap();
    tokio::spawn(async move {
        let _ = serve.await;
    });

    let invite = control::export_invite(&control_dir, "127.0.0.1", addr.port()).unwrap();
    assert_eq!(invite.port, addr.port());
    let invite_json = serde_json::to_string(&invite).unwrap();
    assert!(!invite_json.contains("PRIVATE KEY"));

    // 3) Client: enroll via invite (bootstrap + mTLS certs)
    let client = ClientCore::open(&client_home).unwrap();
    let conn = client
        .connect_with_invite(&invite_json)
        .await
        .expect("connect_with_invite");
    assert!(conn.enrolled);
    assert_eq!(conn.kind, ConnectionKind::Local);

    let profile_cert = std::fs::read_dir(client_home.join("profiles"))
        .unwrap()
        .flatten()
        .map(|e| e.path().join("certificates/client.crt"))
        .find(|p| p.is_file());
    assert!(
        profile_cert.is_some(),
        "client cert must exist after bootstrap"
    );

    // 4) Client: Access Key + TOTP setup
    const ACCESS_KEY: &str = "e2e-access-key";
    let setup = client
        .auth_setup_begin(&conn.id, ACCESS_KEY)
        .await
        .expect("auth_setup_begin");
    let totp = Builder::new()
        .with_secret(Secret::try_from_base32(&setup.totp_secret).unwrap())
        .with_account_name(UI_OPERATOR)
        .with_issuer(Some(ISSUER))
        .build()
        .unwrap();
    let code = totp.generate_current().to_string();
    let authed = client
        .auth_setup_confirm(&conn.id, ACCESS_KEY, &code)
        .await
        .expect("auth_setup_confirm");
    assert!(authed.authenticated);

    // 5) Client: create DBMS vault + KeyPass on "USB"
    let created = client
        .db_create(
            &conn.id,
            usb.to_str().unwrap(),
            "master-password-e2e",
            false,
        )
        .await
        .expect("db_create");
    assert_eq!(created.db_status, DbLifecycle::Unlocked);
    assert_eq!(rt.status().await, DbStatus::Unlocked);

    let keypass_meta = usb.join("avrora").join("keypass.json");
    assert!(
        keypass_meta.is_file(),
        "USB KeyPass must be written under {{usb}}/avrora/keypass.json"
    );

    // 6) Lock via client
    let locked = client.lock(&conn.id).await.expect("lock");
    assert_eq!(locked.db_status, DbLifecycle::Locked);
    assert_eq!(rt.status().await, DbStatus::Locked);

    // 7) Login + unlock with KeyPass
    let code2 = totp.generate_current().to_string();
    let _ = client
        .auth_login(&conn.id, ACCESS_KEY, &code2)
        .await
        .expect("auth_login");

    let unlocked = client
        .unlock(&conn.id, usb.to_str().unwrap(), "master-password-e2e")
        .await
        .expect("unlock");
    assert_eq!(unlocked.db_status, DbLifecycle::Unlocked);
    assert_eq!(rt.status().await, DbStatus::Unlocked);

    let status = client
        .security_status(&conn.id)
        .await
        .expect("security_status");
    assert!(status.enrolled);
    assert!(status.session_active);
    assert!(status.master_unlocked);
    assert_eq!(
        client.db_status(&conn.id).await.unwrap(),
        DbLifecycle::Unlocked
    );
}
