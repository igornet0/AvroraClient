use avrora_client::default_home;
use avrora_client::identity::DeviceIdentity;
use avrora_client::keypass::wrap_and_save;
use avrora_client::transport::{ConnectOpts, ControlClient};
use avrora_client::vault::vault_unlock_with_status;
use avrora_proto::{ControlMsg, DeviceAuthenticator, parse_invite};
use clap::{Parser, Subcommand};
use dmc_vault::key::KeyMaterial;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

#[derive(Parser)]
#[command(name = "avrora-client", about = "Avrora Control Plane client")]
struct Cli {
    #[arg(long)]
    home: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Identity {
        #[command(subcommand)]
        cmd: IdentityCmd,
    },
    Bootstrap {
        #[arg(long)]
        server: String,
        #[arg(long)]
        token: String,
    },
    Auth {
        #[command(subcommand)]
        cmd: AuthCmd,
    },
    Db {
        #[command(subcommand)]
        cmd: DbCmd,
    },
    Unlock {
        #[arg(long)]
        usb: PathBuf,
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        password_env: Option<String>,
    },
    Lock {
        #[arg(long)]
        server: Option<String>,
    },
    Status {
        #[arg(long)]
        server: Option<String>,
    },
    Backup {
        #[command(subcommand)]
        cmd: BackupCmd,
    },
    /// Identity + bootstrap + Access Key / TOTP in one pass
    Setup {
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        token: Option<String>,
        /// Invite JSON file path, or raw JSON starting with `{`
        #[arg(long)]
        invite: Option<String>,
        #[arg(long)]
        access_key_env: Option<String>,
        #[arg(long)]
        totp_env: Option<String>,
    },
    /// Delete this client home (certs, session, local KeyPass copy)
    Reset {
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum IdentityCmd {
    Init,
}

#[derive(Subcommand)]
enum AuthCmd {
    Setup {
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        access_key_env: Option<String>,
        #[arg(long)]
        totp_env: Option<String>,
    },
    Login {
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        access_key_env: Option<String>,
        #[arg(long)]
        totp: Option<String>,
    },
}

#[derive(Subcommand)]
enum BackupCmd {
    Create {
        #[arg(long)]
        id: String,
        #[arg(long)]
        server: Option<String>,
        #[arg(long, default_value_t = false)]
        include_rowstore: bool,
    },
    Verify {
        #[arg(long)]
        id: String,
        #[arg(long)]
        server: Option<String>,
    },
    List {
        #[arg(long)]
        server: Option<String>,
    },
    Restore {
        #[arg(long)]
        id: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        server: Option<String>,
    },
    Recover {
        #[arg(long)]
        target: String,
        #[arg(long)]
        server: Option<String>,
    },
    Status {
        #[arg(long)]
        target: String,
        #[arg(long)]
        server: Option<String>,
    },
}

#[derive(Subcommand)]
enum DbCmd {
    Create {
        #[arg(long)]
        usb: PathBuf,
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        password_env: Option<String>,
        #[arg(long, default_value_t = true)]
        with_demo: bool,
    },
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let cli = Cli::parse();
    let home = cli.home.unwrap_or_else(default_home);
    match cli.cmd {
        Cmd::Identity {
            cmd: IdentityCmd::Init,
        } => {
            let id = DeviceIdentity::init(&home)?;
            println!("device_id={}", id.device_id);
            println!("home={}", home.display());
        }
        Cmd::Bootstrap { server, token } => {
            do_bootstrap(&home, &server, token).await?;
        }
        Cmd::Auth { cmd } => match cmd {
            AuthCmd::Setup {
                server,
                access_key_env,
                totp_env,
            } => {
                do_auth_setup(&home, server.as_deref(), access_key_env.as_deref(), totp_env.as_deref())
                    .await?;
            }
            AuthCmd::Login {
                server,
                access_key_env,
                totp,
            } => {
                let access_key =
                    secret_from_env_or_prompt(access_key_env.as_deref(), "Access Key")?;
                let totp_code = match totp {
                    Some(t) => t,
                    None => prompt("TOTP code")?,
                };
                let mut c = mtls_client(&home, server.as_deref())?;
                let done = c
                    .roundtrip(ControlMsg::AuthLogin {
                        access_key,
                        totp_code,
                    })
                    .await
                    .map_err(|e| e.to_string())?;
                store_session(&home, &done)?;
            }
        },
        Cmd::Db {
            cmd:
                DbCmd::Create {
                    usb,
                    server,
                    password_env,
                    with_demo,
                },
        } => {
            let session = load_session(&home)?;
            let mut password =
                secret_from_env_or_prompt(password_env.as_deref(), "Master Password")?;
            let mut c = mtls_client(&home, server.as_deref())?;
            let reply = c
                .roundtrip(ControlMsg::DbCreate { session, with_demo })
                .await
                .map_err(|e| e.to_string())?;
            let ControlMsg::DbCreateOk {
                mut master_key_hex,
                db_id,
            } = reply
            else {
                return fail(reply);
            };
            let master = KeyMaterial::from_hex(&master_key_hex).map_err(|e| e.to_string())?;
            master_key_hex.zeroize();
            wrap_and_save(
                &usb,
                Some(&home.join("keypass")),
                &master,
                &password,
                &db_id,
            )?;
            password.zeroize();
            println!("database created; KeyPass written to {}", usb.display());
        }
        Cmd::Unlock {
            usb,
            server,
            password_env,
        } => {
            let cred = load_session_cred(&home)?;
            let mut password = secret_from_env_or_prompt(password_env.as_deref(), "Master Password")?;
            let mut c = mtls_client(&home, server.as_deref())?;
            vault_unlock_with_status(
                &mut c,
                &cred.token,
                &cred.unlock_binding_key_hex,
                &usb,
                &password,
            )
            .await?;
            password.zeroize();
            println!("unlocked");
        }
        Cmd::Lock { server } => {
            let session = load_session(&home)?;
            let mut c = mtls_client(&home, server.as_deref())?;
            let reply = c
                .roundtrip(ControlMsg::Lock { session })
                .await
                .map_err(|e| e.to_string())?;
            match reply {
                ControlMsg::LockOk { status } => println!("{status}"),
                other => return fail(other),
            }
        }
        Cmd::Status { server } => {
            let session = load_session(&home)?;
            let mut c = mtls_client(&home, server.as_deref())?;
            let reply = c
                .roundtrip(ControlMsg::DbStatus { session })
                .await
                .map_err(|e| e.to_string())?;
            match reply {
                ControlMsg::DbStatusOk {
                    status,
                    path,
                    db_id,
                } => {
                    println!("status={status}");
                    println!("path={path}");
                    if let Some(id) = db_id {
                        println!("db_id={id}");
                    }
                }
                other => return fail(other),
            }
        }
        Cmd::Backup { cmd } => {
            let cred = load_session_cred(&home)?;
            match cmd {
                BackupCmd::Create {
                    id,
                    server,
                    include_rowstore,
                } => {
                    let mut c = mtls_client(&home, server.as_deref())?;
                    let (backup_id, seq) = avrora_client::backup::backup_create(
                        &mut c,
                        &cred.token,
                        &id,
                        include_rowstore,
                    )
                    .await?;
                    println!("backup_id={backup_id} checkpoint_sequence={seq}");
                }
                BackupCmd::Verify { id, server } => {
                    let mut c = mtls_client(&home, server.as_deref())?;
                    let (seq, valid, errors) =
                        avrora_client::backup::backup_verify(&mut c, &cred.token, &id).await?;
                    println!("checkpoint_sequence={seq} valid={valid}");
                    for e in errors {
                        println!("error: {e}");
                    }
                }
                BackupCmd::List { server } => {
                    let mut c = mtls_client(&home, server.as_deref())?;
                    let items = avrora_client::backup::backup_list(&mut c, &cred.token).await?;
                    for i in items {
                        println!(
                            "{} seq={} valid={} state={} created={}",
                            i.backup_id, i.checkpoint_sequence, i.valid, i.state, i.created_at
                        );
                    }
                }
                BackupCmd::Restore {
                    id,
                    target,
                    server,
                } => {
                    let mut c = mtls_client(&home, server.as_deref())?;
                    let seq = avrora_client::backup::backup_restore(
                        &mut c, &cred.token, &id, &target,
                    )
                    .await?;
                    println!("restored backup={id} target={target} checkpoint_sequence={seq}");
                }
                BackupCmd::Recover { target, server } => {
                    let mut c = mtls_client(&home, server.as_deref())?;
                    let seq =
                        avrora_client::backup::backup_recover(&mut c, &cred.token, &target).await?;
                    println!(
                        "recovered target={target} checkpoint_sequence={seq}; re-auth and unlock required"
                    );
                }
                BackupCmd::Status { target, server } => {
                    let mut c = mtls_client(&home, server.as_deref())?;
                    let (state, seq) =
                        avrora_client::backup::backup_status(&mut c, &cred.token, &target).await?;
                    println!("target={target} state={state} checkpoint_sequence={seq}");
                }
            }
        }
        Cmd::Setup {
            server,
            token,
            invite,
            access_key_env,
            totp_env,
        } => {
            do_setup(
                &home,
                server.as_deref(),
                token.as_deref(),
                invite.as_deref(),
                access_key_env.as_deref(),
                totp_env.as_deref(),
            )
            .await?;
        }
        Cmd::Reset { yes } => {
            reset_client_home(&home, yes)?;
        }
    }
    Ok(())
}

fn mtls_client(home: &PathBuf, server: Option<&str>) -> Result<ControlClient, String> {
    let st = DeviceIdentity::client_json(home)?;
    let server = server
        .map(str::to_string)
        .or(st.server)
        .ok_or("pass --server HOST:PORT")?;
    let (host, port) = parse_server(&server)?;
    ControlClient::connect_config(&ConnectOpts {
        host,
        port,
        home: home.clone(),
        tofu: false,
        expected_fingerprint: None,
    })
}

fn parse_server(s: &str) -> Result<(String, u16), String> {
    let (host, port) = s.rsplit_once(':').ok_or("server must be HOST:PORT")?;
    Ok((
        host.trim_start_matches('[')
            .trim_end_matches(']')
            .to_string(),
        port.parse().map_err(|_| "invalid port")?,
    ))
}

fn store_session(home: &PathBuf, msg: &ControlMsg) -> Result<(), String> {
    match msg {
        ControlMsg::AuthOk {
            token,
            expires_secs,
            device_id,
            unlock_binding_key_hex,
        } => {
            std::fs::write(
                home.join("session.json"),
                serde_json::json!({
                    "token": token,
                    "expires_secs": expires_secs,
                    "device_id": device_id,
                    "unlock_binding_key_hex": unlock_binding_key_hex,
                })
                .to_string(),
            )
            .map_err(|e| e.to_string())?;
            println!("session stored (ttl {expires_secs}s)");
            Ok(())
        }
        other => fail(other.clone()),
    }
}

#[derive(serde::Deserialize)]
struct StoredSession {
    token: String,
    unlock_binding_key_hex: String,
}

fn load_session_cred(home: &PathBuf) -> Result<StoredSession, String> {
    let v: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(home.join("session.json")).map_err(|_| "login first")?,
    )
    .map_err(|e| e.to_string())?;
    let token = v
        .get("token")
        .and_then(|t| t.as_str())
        .map(str::to_string)
        .ok_or_else(|| "corrupt session.json".to_string())?;
    let unlock_binding_key_hex = v
        .get("unlock_binding_key_hex")
        .and_then(|t| t.as_str())
        .map(str::to_string)
        .ok_or_else(|| {
            "session missing unlock_binding_key_hex; run `avrora-client auth login` again".to_string()
        })?;
    Ok(StoredSession {
        token,
        unlock_binding_key_hex,
    })
}

fn load_session(home: &PathBuf) -> Result<String, String> {
    Ok(load_session_cred(home)?.token)
}

fn secret_from_env_or_prompt(env_name: Option<&str>, label: &str) -> Result<String, String> {
    if let Some(name) = env_name {
        return std::env::var(name).map_err(|_| format!("missing env {name}"));
    }
    rpassword::prompt_password(format!("{label}: ")).map_err(|e| e.to_string())
}

fn prompt(label: &str) -> Result<String, String> {
    eprint!("{label}: ");
    let mut s = String::new();
    std::io::stdin()
        .read_line(&mut s)
        .map_err(|e| e.to_string())?;
    Ok(s.trim().to_string())
}

fn fail<T>(msg: ControlMsg) -> Result<T, String> {
    match msg {
        ControlMsg::Error { message } => Err(message),
        other => Err(format!("{other:?}")),
    }
}

async fn do_bootstrap(home: &Path, server: &str, token: String) -> Result<(), String> {
    let id = DeviceIdentity::load(home).or_else(|_| DeviceIdentity::init(home))?;
    let (host, port) = parse_server(server)?;
    let c = ControlClient::connect_config(&ConnectOpts {
        host,
        port,
        home: home.to_path_buf(),
        tofu: true,
        expected_fingerprint: None,
    })?;
    let mut live = c.open().await.map_err(|e| e.to_string())?;
    let begin = live
        .request(ControlMsg::BootstrapBegin {
            token,
            device_id: id.device_id().to_string(),
            public_key_hex: id.public_key_hex(),
        })
        .await
        .map_err(|e| e.to_string())?;
    let ControlMsg::BootstrapChallenge { nonce_hex } = begin else {
        return fail(begin);
    };
    let nonce = hex::decode(&nonce_hex).map_err(|e| e.to_string())?;
    let sig = id.sign(&nonce);
    let done = live
        .request(ControlMsg::BootstrapFinish {
            signature_hex: hex::encode(sig),
        })
        .await
        .map_err(|e| e.to_string())?;
    let ControlMsg::BootstrapOk {
        device_id,
        client_cert_pem,
        client_key_pem,
        ca_cert_pem,
        server_fingerprint,
    } = done
    else {
        return fail(done);
    };
    DeviceIdentity::save_bootstrap(
        home,
        server,
        &server_fingerprint,
        &client_cert_pem,
        &client_key_pem,
        &ca_cert_pem,
    )?;
    println!("enrolled device_id={device_id}");
    println!("server fingerprint={server_fingerprint}");
    Ok(())
}

async fn do_auth_setup(
    home: &Path,
    server: Option<&str>,
    access_key_env: Option<&str>,
    totp_env: Option<&str>,
) -> Result<(), String> {
    let access_key = secret_from_env_or_prompt(access_key_env, "Access Key")?;
    let mut c = mtls_client(&home.to_path_buf(), server)?;
    let begin = c
        .roundtrip(ControlMsg::AuthSetupBegin {
            access_key: access_key.clone(),
        })
        .await
        .map_err(|e| e.to_string())?;
    let ControlMsg::AuthSetupBeginOk {
        totp_secret,
        otpauth_url,
        ..
    } = begin
    else {
        return fail(begin);
    };
    println!("TOTP secret: {totp_secret}");
    println!("otpauth: {otpauth_url}");
    let totp = secret_from_env_or_prompt(totp_env, "TOTP code")?;
    let done = c
        .roundtrip(ControlMsg::AuthSetupConfirm {
            access_key,
            totp_code: totp,
        })
        .await
        .map_err(|e| e.to_string())?;
    store_session(&home.to_path_buf(), &done)
}

async fn do_setup(
    home: &Path,
    server: Option<&str>,
    token: Option<&str>,
    invite: Option<&str>,
    access_key_env: Option<&str>,
    totp_env: Option<&str>,
) -> Result<(), String> {
    let _ = DeviceIdentity::load(home).or_else(|_| DeviceIdentity::init(home))?;
    println!("home={}", home.display());

    let enrolled = home.join("certificates/client.crt").is_file();
    if !enrolled {
        let (srv, tok) = resolve_bootstrap(server, token, invite)?;
        do_bootstrap(home, &srv, tok).await?;
    } else {
        println!("already enrolled; skipping bootstrap");
    }

    do_auth_setup(home, server, access_key_env, totp_env).await
}

fn resolve_bootstrap(
    server: Option<&str>,
    token: Option<&str>,
    invite: Option<&str>,
) -> Result<(String, String), String> {
    if let Some(inv) = invite {
        let parsed = load_invite(inv)?;
        let srv = format!("{}:{}", parsed.server, parsed.port);
        return Ok((srv, parsed.bootstrap_token));
    }
    let srv = server
        .map(str::to_string)
        .ok_or("setup needs --invite PATH|JSON or --server HOST:PORT --token AVR-…")?;
    let tok = token
        .map(str::to_string)
        .ok_or("setup needs --token (or --invite)")?;
    Ok((srv, tok))
}

fn load_invite(invite: &str) -> Result<avrora_proto::InviteV1, String> {
    let raw = if invite.trim_start().starts_with('{') {
        invite.to_string()
    } else {
        std::fs::read_to_string(invite).map_err(|e| format!("read invite: {e}"))?
    };
    parse_invite(&raw).map_err(|e| e.to_string())
}

fn reset_client_home(home: &Path, yes: bool) -> Result<(), String> {
    if !yes {
        return Err("refusing to reset without --yes".into());
    }
    if home == Path::new("/") {
        return Err("refusing to reset unsafe home /".into());
    }
    if let Some(user_home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        if home == Path::new(&user_home) {
            return Err("refusing to reset $HOME".into());
        }
    }
    if !home.exists() {
        println!("nothing to reset ({})", home.display());
        return Ok(());
    }
    std::fs::remove_dir_all(home).map_err(|e| e.to_string())?;
    println!("removed {}", home.display());
    Ok(())
}
