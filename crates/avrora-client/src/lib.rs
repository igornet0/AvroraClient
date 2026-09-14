//! Avrora Control Plane client library.

pub mod backup;
pub mod data;
pub mod identity;
pub mod keypass;
pub mod transport;
pub mod unlock_blob;
pub mod vault;

pub use data::DataClient;
pub use identity::DeviceIdentity;
pub use transport::{ConnectOpts, ControlClient, LiveConn};

use std::path::{Path, PathBuf};

pub fn default_home() -> PathBuf {
    std::env::var("AVRORA_CLIENT_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            dirs_home()
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".avrora")
        })
}

fn dirs_home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

pub fn ensure_dir(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}
