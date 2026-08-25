use std::path::PathBuf;
use std::process::Command;

fn client() -> Command {
    Command::new(env!("CARGO_BIN_EXE_avrora-client"))
}

#[test]
fn reset_requires_yes_and_wipes_home() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("client-home");
    std::fs::create_dir_all(home.join("certificates")).unwrap();
    std::fs::write(home.join("session.json"), "{}").unwrap();

    let refused = client()
        .args(["--home", home.to_str().unwrap(), "reset"])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(home.join("session.json").is_file());

    let ok = client()
        .args(["--home", home.to_str().unwrap(), "reset", "--yes"])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(!home.exists());
}

#[test]
fn setup_without_invite_or_token_fails() {
    let dir = tempfile::tempdir().unwrap();
    let home: PathBuf = dir.path().join("h");
    let out = client()
        .args(["--home", home.to_str().unwrap(), "setup"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        err.contains("--invite") || err.contains("--token") || err.contains("setup needs"),
        "{err}"
    );
}
