use std::path::Path;

use avrora_proto::{KeyPassProvider, ProtoError};
use dmc_vault::key::KeyMaterial;
use dmc_vault::keypass::{self, KeyPassBundle};

pub struct UsbKeyPass;

impl KeyPassProvider for UsbKeyPass {
    fn load_from_mount(&self, mount: &Path) -> Result<(), ProtoError> {
        let dir = keypass::usb_dir(mount);
        if keypass::exists(&dir) {
            Ok(())
        } else {
            Err(ProtoError::Protocol(format!(
                "no KeyPass at {}",
                dir.display()
            )))
        }
    }
}

pub fn load_bundle(mount: &Path) -> Result<KeyPassBundle, String> {
    keypass::load(&keypass::usb_dir(mount)).map_err(|e| e.to_string())
}

pub fn save_bundle(mount: &Path, bundle: &KeyPassBundle) -> Result<(), String> {
    keypass::save(&keypass::usb_dir(mount), bundle).map_err(|e| e.to_string())
}

pub fn wrap_and_save(
    mount: &Path,
    local_dir: Option<&Path>,
    master: &KeyMaterial,
    password: &str,
    db_id: &str,
) -> Result<(), String> {
    let bundle = keypass::wrap(master, password, db_id).map_err(|e| e.to_string())?;
    save_bundle(mount, &bundle)?;
    if let Some(local) = local_dir {
        keypass::save(local, &bundle).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub fn unwrap_master(
    mount: &Path,
    password: &str,
    expected_db_id: Option<&str>,
) -> Result<KeyMaterial, String> {
    let bundle = load_bundle(mount)?;
    keypass::unwrap_for_db(&bundle, password, expected_db_id).map_err(|e| e.to_string())
}

pub fn list_mounts() -> Vec<std::path::PathBuf> {
    #[cfg(target_os = "macos")]
    {
        list_children(std::path::Path::new("/Volumes"))
    }
    #[cfg(target_os = "linux")]
    {
        let mut out = Vec::new();
        for root in ["/media", "/mnt", "/run/media"] {
            out.extend(list_children(std::path::Path::new(root)));
        }
        out
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Vec::new()
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn list_children(root: &Path) -> Vec<std::path::PathBuf> {
    let Ok(rd) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    rd.flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect()
}
