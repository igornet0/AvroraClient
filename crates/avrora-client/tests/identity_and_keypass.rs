use avrora_client::identity::DeviceIdentity;
use avrora_client::keypass::{unwrap_master, wrap_and_save, UsbKeyPass};
use avrora_proto::{DeviceAuthenticator, KeyPassProvider};
use dmc_vault::key::KeyMaterial;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

#[test]
fn identity_init_load_and_sign_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");

    let id = DeviceIdentity::init(&home).unwrap();
    assert!(home.join("identity.key").is_file());
    assert!(home.join("identity.pub").is_file());
    assert!(home.join("client.json").is_file());
    assert!(id.device_id.starts_with("dev_"));

    let loaded = DeviceIdentity::load(&home).unwrap();
    assert_eq!(loaded.device_id, id.device_id);
    assert_eq!(loaded.public_key_hex(), id.public_key_hex());

    let challenge = b"avrora-bootstrap-challenge";
    let sig = loaded.sign(challenge);
    assert_eq!(sig.len(), 64);

    let pk = hex::decode(loaded.public_key_hex()).unwrap();
    let vk = VerifyingKey::from_bytes(pk.as_slice().try_into().unwrap()).unwrap();
    let signature = Signature::from_bytes(sig.as_slice().try_into().unwrap());
    vk.verify(challenge, &signature).unwrap();

    DeviceIdentity::save_bootstrap(
        &home,
        "127.0.0.1:7432",
        "deadbeef",
        "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n",
        "-----BEGIN PRIVATE KEY-----\nB\n-----END PRIVATE KEY-----\n",
        "-----BEGIN CERTIFICATE-----\nC\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let st = DeviceIdentity::client_json(&home).unwrap();
    assert_eq!(st.server.as_deref(), Some("127.0.0.1:7432"));
    assert_eq!(st.server_fingerprint.as_deref(), Some("deadbeef"));
    assert!(home.join("certificates/client.crt").is_file());
    assert!(home.join("certificates/client.key").is_file());
    assert!(home.join("certificates/ca.crt").is_file());
}

#[test]
fn identity_init_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let first = DeviceIdentity::init(&home).unwrap();
    let second = DeviceIdentity::init(&home).unwrap();
    assert_eq!(first.device_id, second.device_id);
    assert_eq!(first.public_key_hex(), second.public_key_hex());
}

#[test]
fn keypass_wrap_save_unwrap_on_usb_mount() {
    let dir = tempfile::tempdir().unwrap();
    let usb = dir.path().join("usb");
    let local = dir.path().join("local.keypass");
    std::fs::create_dir(&usb).unwrap();

    let master = KeyMaterial::random();
    let db_id = "abc123";
    wrap_and_save(&usb, Some(&local), &master, "correct-horse", db_id).unwrap();

    assert!(UsbKeyPass.load_from_mount(&usb).is_ok());
    let got = unwrap_master(&usb, "correct-horse", Some(db_id)).unwrap();
    assert_eq!(got.to_hex(), master.to_hex());

    assert!(unwrap_master(&usb, "wrong-password", Some(db_id)).is_err());
    assert!(unwrap_master(&usb, "correct-horse", Some("other-db")).is_err());

    let local_bundle = dmc_vault::keypass::load(&local).unwrap();
    let from_local =
        dmc_vault::keypass::unwrap_for_db(&local_bundle, "correct-horse", Some(db_id)).unwrap();
    assert_eq!(from_local.to_hex(), master.to_hex());
}

#[test]
fn keypass_provider_errors_when_missing() {
    let dir = tempfile::tempdir().unwrap();
    let usb = dir.path().join("empty-usb");
    std::fs::create_dir(&usb).unwrap();
    assert!(UsbKeyPass.load_from_mount(&usb).is_err());
}
