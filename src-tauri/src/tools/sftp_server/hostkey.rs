//! The server's Ed25519 host key, kept in the app data dir so clients see the
//! same key on every start. Written in OpenSSH format with owner-only
//! permissions on Unix. No Tauri types.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use russh::keys::ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};
use thiserror::Error;

/// Folder under the app data dir.
pub const DIR_NAME: &str = "sftp-server";
/// Host key file name.
pub const FILE_NAME: &str = "host_ed25519_key";
/// A host key file is tiny; refuse to read anything large.
const MAX_KEY_BYTES: u64 = 16 * 1024;

#[derive(Debug, Error)]
pub enum HostKeyError {
    #[error("could not {0} {1}: {2}")]
    Io(&'static str, String, std::io::Error),
    #[error("the saved host key at {0} could not be read ({1}); use Regenerate to replace it")]
    Corrupt(String, String),
    #[error("could not generate a host key: {0}")]
    Generate(String),
}

/// Where the host key lives under `data_dir`.
pub fn key_path(data_dir: &Path) -> PathBuf {
    data_dir.join(DIR_NAME).join(FILE_NAME)
}

/// SHA256 fingerprint as OpenSSH prints it (`SHA256:...`).
pub fn fingerprint(key: &PrivateKey) -> String {
    key.public_key().fingerprint(HashAlg::Sha256).to_string()
}

/// Load the host key, creating one on first use. A file that exists but does
/// not parse is reported, never silently replaced.
pub fn load_or_create(data_dir: &Path) -> Result<PrivateKey, HostKeyError> {
    let path = key_path(data_dir);
    match fs::symlink_metadata(&path) {
        Ok(_) => load(&path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => regenerate(data_dir),
        Err(e) => Err(HostKeyError::Io("read", path.display().to_string(), e)),
    }
}

fn load(path: &Path) -> Result<PrivateKey, HostKeyError> {
    let shown = path.display().to_string();
    let meta =
        fs::symlink_metadata(path).map_err(|e| HostKeyError::Io("read", shown.clone(), e))?;
    if !meta.is_file() {
        return Err(HostKeyError::Corrupt(shown, "not a regular file".into()));
    }
    let mut text = String::new();
    fs::File::open(path)
        .and_then(|f| f.take(MAX_KEY_BYTES).read_to_string(&mut text))
        .map_err(|e| HostKeyError::Io("read", shown.clone(), e))?;
    let key = PrivateKey::from_openssh(text.as_bytes())
        .map_err(|e| HostKeyError::Corrupt(shown.clone(), e.to_string()))?;
    text.clear();
    if key.algorithm() != Algorithm::Ed25519 || key.is_encrypted() {
        return Err(HostKeyError::Corrupt(
            shown,
            "not an unencrypted Ed25519 key".into(),
        ));
    }
    #[cfg(unix)]
    {
        // Tighten permissions if someone loosened them.
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
    }
    Ok(key)
}

/// Generate a new host key and atomically replace any saved one.
pub fn regenerate(data_dir: &Path) -> Result<PrivateKey, HostKeyError> {
    let dir = data_dir.join(DIR_NAME);
    fs::create_dir_all(&dir)
        .map_err(|e| HostKeyError::Io("create", dir.display().to_string(), e))?;
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
        .map_err(|e| HostKeyError::Generate(e.to_string()))?;
    let pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|e| HostKeyError::Generate(e.to_string()))?;

    let path = dir.join(FILE_NAME);
    let tmp = dir.join(format!(".{FILE_NAME}.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let shown = tmp.display().to_string();
    let mut f = o
        .open(&tmp)
        .map_err(|e| HostKeyError::Io("create", shown.clone(), e))?;
    let written = f.write_all(pem.as_bytes()).and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(HostKeyError::Io("write", shown, e));
    }
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(HostKeyError::Io("save", path.display().to_string(), e));
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("omnipacket_sftpd_key_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn key_is_created_once_and_reused() {
        let d = temp("reuse");
        let a = load_or_create(&d).unwrap();
        let b = load_or_create(&d).unwrap();
        assert_eq!(fingerprint(&a), fingerprint(&b));
        assert!(fingerprint(&a).starts_with("SHA256:"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(key_path(&d)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let c = regenerate(&d).unwrap();
        assert_ne!(fingerprint(&a), fingerprint(&c));
        assert_eq!(fingerprint(&load_or_create(&d).unwrap()), fingerprint(&c));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn corrupt_key_is_reported_not_replaced() {
        let d = temp("corrupt");
        fs::create_dir_all(d.join(DIR_NAME)).unwrap();
        fs::write(key_path(&d), b"not a key").unwrap();
        let err = load_or_create(&d).unwrap_err();
        assert!(err.to_string().contains("Regenerate"), "{err}");
        assert_eq!(fs::read(key_path(&d)).unwrap(), b"not a key");
        let _ = fs::remove_dir_all(&d);
    }
}
