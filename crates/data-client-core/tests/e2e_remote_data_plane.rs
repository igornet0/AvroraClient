//! Remote Event Plane over mTLS DataMsg: put → subscribe → consume → ack → lag.

use std::net::SocketAddr;

use avrora_client::data::DataClient;
use avrora_client::identity::DeviceIdentity;
use avrora_client::transport::{ConnectOpts, ControlClient};
use avrora_proto::{ControlMsg, DataResponse, DeviceAuthenticator};
use dmc_core::channel::ChannelSpec;
use dmc_core::control;
use dmc_core::control::sessions::ControlSessions;
use dmc_core::runtime::{DbStatus, Runtime};
use dmc_core::stream::{StreamDirection, StreamSpec};
use dmc_core::StreamId;
use dmc_security::{AuthManager, ISSUER, UI_OPERATOR, ui_auth_path};
use dmc_vault::key::KeyPath;
use dmc_vault::{Permission, PermissionSet};
use totp_rs::{Builder, Secret};

#[tokio::test]
async fn remote_put_consume_ack_and_reconnect_redelivers() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("store.dbs.json");
    let control_dir = dir.path().join("control");
    let client_home = dir.path().join("client");

    let init = control::init_control(&control_dir).unwrap();
    let token = init.token.clone();
    let rt = Runtime::at_path(&db_path);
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

    let id = DeviceIdentity::init(&client_home).unwrap();
    let c = ControlClient::connect_config(&ConnectOpts {
        host: "127.0.0.1".into(),
        port: addr.port(),
        home: client_home.clone(),
        tofu: true,
        expected_fingerprint: None,
    })
    .unwrap();
    let mut live = c.open().await.unwrap();
    let begin = live
        .request(ControlMsg::BootstrapBegin {
            token,
            device_id: id.device_id().to_string(),
            public_key_hex: id.public_key_hex(),
        })
        .await
        .unwrap();
    let ControlMsg::BootstrapChallenge { nonce_hex } = begin else {
        panic!("{begin:?}");
    };
    let done = live
        .request(ControlMsg::BootstrapFinish {
            signature_hex: hex::encode(id.sign(&hex::decode(nonce_hex).unwrap())),
        })
        .await
        .unwrap();
    let ControlMsg::BootstrapOk {
        client_cert_pem,
        client_key_pem,
        ca_cert_pem,
        server_fingerprint,
        ..
    } = done
    else {
        panic!("{done:?}");
    };
    DeviceIdentity::save_bootstrap(
        &client_home,
        &format!("127.0.0.1:{}", addr.port()),
        &server_fingerprint,
        &client_cert_pem,
        &client_key_pem,
        &ca_cert_pem,
    )
    .unwrap();

    let mut mtls = ControlClient::connect_config(&ConnectOpts {
        host: "127.0.0.1".into(),
        port: addr.port(),
        home: client_home.clone(),
        tofu: false,
        expected_fingerprint: None,
    })
    .unwrap();
    let setup = mtls
        .roundtrip(ControlMsg::AuthSetupBegin {
            access_key: "secret-access-key".into(),
        })
        .await
        .unwrap();
    let ControlMsg::AuthSetupBeginOk { totp_secret, .. } = setup else {
        panic!("{setup:?}");
    };
    let totp = Builder::new()
        .with_secret(Secret::try_from_base32(&totp_secret).unwrap())
        .with_account_name(UI_OPERATOR)
        .with_issuer(Some(ISSUER))
        .build()
        .unwrap();
    let auth_ok = mtls
        .roundtrip(ControlMsg::AuthSetupConfirm {
            access_key: "secret-access-key".into(),
            totp_code: totp.generate_current().to_string(),
        })
        .await
        .unwrap();
    let ControlMsg::AuthOk {
        token: control_session,
        ..
    } = auth_ok
    else {
        panic!("{auth_ok:?}");
    };
    let created = mtls
        .roundtrip(ControlMsg::DbCreate {
            session: control_session.clone(),
            with_demo: false,
        })
        .await
        .unwrap();
    assert!(matches!(created, ControlMsg::DbCreateOk { .. }));
    assert_eq!(rt.status().await, DbStatus::Unlocked);

    let admin = rt.admin_session().await.unwrap();
    rt.create_role(
        &admin,
        "finance".into(),
        "Finance".into(),
        KeyPath::parse("company/finance").unwrap(),
        PermissionSet::empty().with(Permission::Read),
    )
    .await
    .unwrap();
    rt.create_user(&admin, "alice".into(), vec!["finance".into()])
        .await
        .unwrap();
    rt.configure_channel(ChannelSpec::internal("bus"))
        .await
        .unwrap();
    rt.create_stream(StreamSpec {
        id: StreamId::from("finance-read"),
        direction: StreamDirection::Outbound,
        channel_id: "bus".into(),
        path_scope: KeyPath::parse("company/finance").unwrap(),
        required_perms: PermissionSet::empty().with(Permission::Read),
    })
    .await
    .unwrap();

    let live = mtls.open().await.unwrap();
    let mut data = DataClient::bind(live, control_session.clone());
    data.open_admin_session().await.unwrap();
    let put = data
        .put_path(
            "company/finance/inv/1",
            b"hello",
            None,
            Some("idem-1"),
        )
        .await
        .unwrap();
    let DataResponse::Put {
        event_id,
        sequence,
        replay,
    } = put
    else {
        panic!("{put:?}");
    };
    assert!(!replay);
    let replayed = data
        .put_path(
            "company/finance/inv/1",
            b"hello",
            None,
            Some("idem-1"),
        )
        .await
        .unwrap();
    let DataResponse::Put {
        event_id: replay_id,
        sequence: replay_seq,
        replay: is_replay,
    } = replayed
    else {
        panic!("{replayed:?}");
    };
    assert!(is_replay);
    assert_eq!(replay_id, event_id);
    assert_eq!(replay_seq, sequence);

    data.open_user_session("alice", Some("dev-a")).await.unwrap();
    let sub = data
        .create_subscription("finance-read", Some("finance-consumer"))
        .await
        .unwrap();
    let DataResponse::Subscription { subscription_id } = sub else {
        panic!("{sub:?}");
    };
    data.set_retry_immediate(&subscription_id).await.unwrap();

    let consumed = data.consume(&subscription_id).await.unwrap();
    let DataResponse::Events { events } = consumed else {
        panic!("{consumed:?}");
    };
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].payload, b"hello");
    assert_eq!(events[0].sequence, sequence);
    let delivery_id = events[0].delivery.delivery_id.clone();
    data.ack(&subscription_id, &delivery_id).await.unwrap();

    let lag = data.consumer_lag(&subscription_id).await.unwrap();
    let DataResponse::Lag { lag } = lag else {
        panic!("{lag:?}");
    };
    assert_eq!(lag.offset, sequence);
    assert!(lag.pending.is_none());

    data.open_admin_session().await.unwrap();
    data.put_path("company/finance/inv/2", b"two", None, Some("idem-2"))
        .await
        .unwrap();
    data.open_user_session("alice", Some("dev-a")).await.unwrap();
    let pending = data.consume(&subscription_id).await.unwrap();
    let DataResponse::Events { events: pending_ev } = pending else {
        panic!("{pending:?}");
    };
    assert_eq!(pending_ev.len(), 1);
    assert_eq!(pending_ev[0].payload, b"two");
    let seq2 = pending_ev[0].sequence;

    drop(data);
    let live2 = ControlClient::connect_config(&ConnectOpts {
        host: "127.0.0.1".into(),
        port: addr.port(),
        home: client_home,
        tofu: false,
        expected_fingerprint: None,
    })
    .unwrap()
    .open()
    .await
    .unwrap();
    let mut data2 = DataClient::bind(live2, control_session);
    data2.open_user_session("alice", Some("dev-a")).await.unwrap();
    let again = data2.consume(&subscription_id).await.unwrap();
    let DataResponse::Events { events: again_ev } = again else {
        panic!("{again:?}");
    };
    assert_eq!(again_ev.len(), 1);
    assert_eq!(again_ev[0].sequence, seq2);
    assert_eq!(again_ev[0].payload, b"two");
    data2
        .ack(&subscription_id, &again_ev[0].delivery.delivery_id)
        .await
        .unwrap();
}

#[tokio::test]
async fn remote_replay_history_unavailable() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("store.dbs.json");
    let control_dir = dir.path().join("control");
    let client_home = dir.path().join("client");

    let init = control::init_control(&control_dir).unwrap();
    let token = init.token.clone();
    let rt = Runtime::at_path(&db_path);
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

    let id = DeviceIdentity::init(&client_home).unwrap();
    let c = ControlClient::connect_config(&ConnectOpts {
        host: "127.0.0.1".into(),
        port: addr.port(),
        home: client_home.clone(),
        tofu: true,
        expected_fingerprint: None,
    })
    .unwrap();
    let mut live = c.open().await.unwrap();
    let begin = live
        .request(ControlMsg::BootstrapBegin {
            token,
            device_id: id.device_id().to_string(),
            public_key_hex: id.public_key_hex(),
        })
        .await
        .unwrap();
    let ControlMsg::BootstrapChallenge { nonce_hex } = begin else {
        panic!("{begin:?}");
    };
    let done = live
        .request(ControlMsg::BootstrapFinish {
            signature_hex: hex::encode(id.sign(&hex::decode(nonce_hex).unwrap())),
        })
        .await
        .unwrap();
    let ControlMsg::BootstrapOk {
        client_cert_pem,
        client_key_pem,
        ca_cert_pem,
        server_fingerprint,
        ..
    } = done
    else {
        panic!("{done:?}");
    };
    DeviceIdentity::save_bootstrap(
        &client_home,
        &format!("127.0.0.1:{}", addr.port()),
        &server_fingerprint,
        &client_cert_pem,
        &client_key_pem,
        &ca_cert_pem,
    )
    .unwrap();

    let mut mtls = ControlClient::connect_config(&ConnectOpts {
        host: "127.0.0.1".into(),
        port: addr.port(),
        home: client_home.clone(),
        tofu: false,
        expected_fingerprint: None,
    })
    .unwrap();
    let setup = mtls
        .roundtrip(ControlMsg::AuthSetupBegin {
            access_key: "secret-access-key".into(),
        })
        .await
        .unwrap();
    let ControlMsg::AuthSetupBeginOk { totp_secret, .. } = setup else {
        panic!("{setup:?}");
    };
    let totp = Builder::new()
        .with_secret(Secret::try_from_base32(&totp_secret).unwrap())
        .with_account_name(UI_OPERATOR)
        .with_issuer(Some(ISSUER))
        .build()
        .unwrap();
    let auth_ok = mtls
        .roundtrip(ControlMsg::AuthSetupConfirm {
            access_key: "secret-access-key".into(),
            totp_code: totp.generate_current().to_string(),
        })
        .await
        .unwrap();
    let ControlMsg::AuthOk {
        token: control_session,
        ..
    } = auth_ok
    else {
        panic!("{auth_ok:?}");
    };
    let created = mtls
        .roundtrip(ControlMsg::DbCreate {
            session: control_session.clone(),
            with_demo: false,
        })
        .await
        .unwrap();
    assert!(matches!(created, ControlMsg::DbCreateOk { .. }));

    let admin = rt.admin_session().await.unwrap();
    rt.create_role(
        &admin,
        "finance".into(),
        "Finance".into(),
        KeyPath::parse("company/finance").unwrap(),
        PermissionSet::empty().with(Permission::Read),
    )
    .await
    .unwrap();
    rt.create_user(&admin, "alice".into(), vec!["finance".into()])
        .await
        .unwrap();
    rt.configure_channel(ChannelSpec::internal("bus"))
        .await
        .unwrap();
    rt.create_stream(StreamSpec {
        id: StreamId::from("finance-read"),
        direction: StreamDirection::Outbound,
        channel_id: "bus".into(),
        path_scope: KeyPath::parse("company/finance").unwrap(),
        required_perms: PermissionSet::empty().with(Permission::Read),
    })
    .await
    .unwrap();

    let live = mtls.open().await.unwrap();
    let mut data = DataClient::bind(live, control_session);
    data.open_user_session("alice", Some("dev-a")).await.unwrap();
    let sub = data
        .create_subscription("finance-read", None)
        .await
        .unwrap();
    let DataResponse::Subscription { subscription_id } = sub else {
        panic!("{sub:?}");
    };
    data.open_admin_session().await.unwrap();
    data.put_path("company/finance/item/1", b"v1", None, None)
        .await
        .unwrap();
    data.open_user_session("alice", Some("dev-a")).await.unwrap();
    let err = data
        .replay(&subscription_id, 0, 10)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("HISTORY_UNAVAILABLE"),
        "expected HISTORY_UNAVAILABLE wire code, got {err}"
    );
    assert!(
        err.contains("sequence=Some(1)"),
        "expected oldest_available in wire error, got {err}"
    );
}
