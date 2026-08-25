use avrora_proto::{InviteV1, parse_invite};
use data_client_core::ClientCore;

#[test]
fn preview_invite_accepts_valid_json() {
    let invite = InviteV1 {
        version: 1,
        server: "127.0.0.1".into(),
        port: 7432,
        bootstrap_token: "AVR-TEST-TEST-TEST-TEST".into(),
        ca_pem: "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n".into(),
        server_fingerprint: "ab".repeat(32),
    };
    let json = serde_json::to_string(&invite).unwrap();
    let parsed = ClientCore::preview_invite(&json).unwrap();
    assert_eq!(parsed.server, "127.0.0.1");
    assert_eq!(parsed.server_fingerprint.len(), 64);
}

#[test]
fn preview_invite_pins_fingerprint_format() {
    let err = parse_invite(
        r#"{
            "version": 1,
            "server": "db.example.com",
            "port": 7432,
            "bootstrap_token": "AVR-AAAA-BBBB-CCCC-DDDD",
            "ca_pem": "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----",
            "server_fingerprint": "not-a-hash"
        }"#,
    )
    .unwrap_err();
    assert!(err.to_string().contains("fingerprint"));
}

#[tokio::test]
async fn local_status_without_init() {
    let dir = tempfile::tempdir().unwrap();
    let core = ClientCore::open(dir.path().join("home")).unwrap();
    let st = core.local_status().await;
    assert!(!st.initialized);
    assert!(st.pid.is_none());
}

#[tokio::test]
async fn local_init_start_and_connect_if_avrora_present() {
    let bin = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../DataModelCore/target/debug/avrora");
    if !bin.is_file() {
        eprintln!("skip local start smoke: avrora binary not built");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let core = ClientCore::open(dir.path().join("home")).unwrap();
    let invite = core.local_init(0).await.expect("local_init");
    core.local_start().await.expect("local_start");
    let st = core.local_status().await;
    assert!(st.running, "local server should be running");
    assert_ne!(st.control_port, 7432, "should not steal make-up control port by default");

    let fresh = core.local_invite().await.expect("local_invite");
    assert_eq!(fresh.port, st.control_port);
    assert_eq!(fresh.server_fingerprint, invite.server_fingerprint);

    let conn = core
        .connect_with_invite(&serde_json::to_string(&fresh).unwrap())
        .await
        .expect("connect_with_invite");
    assert!(conn.enrolled);
    assert_eq!(conn.kind, data_client_core::ConnectionKind::Local);

    core.local_stop().await.expect("local_stop");
}
