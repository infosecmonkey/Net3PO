//! Private key discovery and generation for the SSH and SFTP tools.
//!
//! `list_keys` scans one folder (normally `~/.ssh`) and keeps only files that
//! look like private keys, reading at most a small bounded prefix of each.
//! Key contents never leave this module: callers get a path, a type label,
//! the comment and fingerprint when cheap, and whether a passphrase is
//! needed. `generate_key` writes a new OpenSSH key pair with owner-only
//! permissions and never overwrites an existing file. No Tauri types here.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use russh::keys::ssh_key::private::{EcdsaKeypair, Ed25519Keypair, KeypairData, RsaKeypair};
use russh::keys::ssh_key::{self, EcdsaCurve, HashAlg, LineEnding, PrivateKey, PublicKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Most bytes read from any candidate file. Real private keys (even RSA
/// 16384 in PuTTY format) are far below this.
pub const MAX_KEY_BYTES: u64 = 64 * 1024;
/// Most bytes read from a `.pub` file when looking for a comment.
const MAX_PUB_BYTES: u64 = 16 * 1024;
/// Most directory entries looked at, so a huge folder cannot stall the UI.
const MAX_ENTRIES: usize = 2000;
/// Longest key file name accepted for generation.
const MAX_NAME: usize = 64;
/// Longest comment accepted for generation.
const MAX_COMMENT: usize = 256;
/// Longest passphrase accepted for generation.
const MAX_PASSPHRASE: usize = 1024;

/// Files in `~/.ssh` that are never private keys.
const NOT_KEYS: &[&str] = &[
    "known_hosts",
    "known_hosts.old",
    "authorized_keys",
    "authorized_keys2",
    "config",
    "environment",
    "rc",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum KeyError {
    #[error("enter a file name")]
    NoName,
    #[error(
        "file name must be at most {MAX_NAME} characters: letters, digits, dot, dash or underscore, not starting with a dot"
    )]
    BadName,
    #[error("'{0}' is a reserved file name in .ssh")]
    ReservedName(String),
    #[error("{0} already exists; choose another name")]
    Exists(String),
    #[error("comment must be at most {MAX_COMMENT} characters on one line")]
    BadComment,
    #[error("passphrase must be at most {MAX_PASSPHRASE} bytes")]
    BadPassphrase,
    #[error("unknown key type '{0}'")]
    BadKind(String),
    #[error("key generation failed: {0}")]
    Generate(String),
    #[error("{0}")]
    Io(String),
}

fn io(context: &str, path: &Path, e: std::io::Error) -> KeyError {
    KeyError::Io(format!("{context} {}: {e}", path.display()))
}

/// One private key found on disk. Holds no key material.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KeyInfo {
    /// Full path to the private key file.
    pub path: String,
    /// File name only.
    pub name: String,
    /// Key type, such as "ED25519", "RSA 3072" or "ECDSA P-256".
    pub kind: String,
    /// File format: "OpenSSH", "PEM", "PKCS#8" or "PuTTY".
    pub format: String,
    /// Key comment, from the key or its `.pub` file.
    pub comment: Option<String>,
    /// SHA-256 fingerprint, when it can be computed without a passphrase.
    pub fingerprint: Option<String>,
    /// The key needs a passphrase to load.
    pub encrypted: bool,
    /// The SSH client can load this key.
    pub supported: bool,
    /// Why the key is unsupported, or other short detail.
    pub note: Option<String>,
}

/// Human label for a public key: type plus size or curve.
fn kind_label(public: &PublicKey) -> String {
    use ssh_key::public::KeyData;
    match public.key_data() {
        KeyData::Ed25519(_) => "ED25519".into(),
        KeyData::Rsa(k) => format!("RSA {}", k.key_size()),
        KeyData::Ecdsa(k) => match k.curve() {
            EcdsaCurve::NistP256 => "ECDSA P-256".into(),
            EcdsaCurve::NistP384 => "ECDSA P-384".into(),
            EcdsaCurve::NistP521 => "ECDSA P-521".into(),
        },
        other => other.algorithm().to_string().to_uppercase(),
    }
}

fn fingerprint(public: &PublicKey) -> String {
    public.fingerprint(HashAlg::Sha256).to_string()
}

fn non_empty(s: &str) -> Option<String> {
    let t = s.trim();
    (!t.is_empty()).then(|| t.to_string())
}

/// Read at most `limit` bytes of `path`. Returns None for files larger than
/// the limit so oversized files are skipped rather than half parsed.
fn read_bounded(path: &Path, limit: u64) -> Option<Zeroizing<Vec<u8>>> {
    let f = fs::File::open(path).ok()?;
    let mut buf = Zeroizing::new(Vec::new());
    f.take(limit + 1).read_to_end(&mut buf).ok()?;
    (buf.len() as u64 <= limit).then_some(buf)
}

/// Comment from the matching `.pub` file, if there is one.
fn pub_comment(path: &Path) -> Option<String> {
    let mut p = path.as_os_str().to_owned();
    p.push(".pub");
    let bytes = read_bounded(Path::new(&p), MAX_PUB_BYTES)?;
    let text = std::str::from_utf8(&bytes).ok()?;
    let line = text.lines().next()?;
    let mut parts = line.splitn(3, ' ');
    parts.next()?;
    parts.next()?;
    parts.next().and_then(non_empty)
}

/// Classify file contents. Returns None when the text is not a private key.
/// `path` is only used for the result and for the `.pub` comment fallback.
pub fn detect_key(path: &Path, text: &str) -> Option<KeyInfo> {
    let trimmed = text.trim_start();
    let first = trimmed.lines().next().unwrap_or("").trim();
    let mut info = KeyInfo {
        path: path.to_string_lossy().into_owned(),
        name: path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        kind: String::new(),
        format: String::new(),
        comment: None,
        fingerprint: None,
        encrypted: false,
        supported: true,
        note: None,
    };

    if let Some(rest) = first.strip_prefix("PuTTY-User-Key-File-") {
        detect_ppk(&mut info, rest, trimmed);
    } else {
        match first {
            "-----BEGIN OPENSSH PRIVATE KEY-----" => detect_openssh(&mut info, trimmed),
            "-----BEGIN RSA PRIVATE KEY-----" => detect_pem(&mut info, "RSA", "PEM", trimmed),
            "-----BEGIN EC PRIVATE KEY-----" => detect_pem(&mut info, "ECDSA", "PEM", trimmed),
            "-----BEGIN PRIVATE KEY-----" => detect_pem(&mut info, "", "PKCS#8", trimmed),
            "-----BEGIN ENCRYPTED PRIVATE KEY-----" => {
                info.format = "PKCS#8".into();
                info.kind = "Encrypted".into();
                info.encrypted = true;
            }
            "-----BEGIN DSA PRIVATE KEY-----" => {
                info.format = "PEM".into();
                info.kind = "DSA".into();
                info.supported = false;
                info.note = Some("DSA keys are obsolete and not supported".into());
            }
            _ => return None,
        }
    }
    if info.comment.is_none() {
        info.comment = pub_comment(path);
    }
    Some(info)
}

fn detect_openssh(info: &mut KeyInfo, text: &str) {
    info.format = "OpenSSH".into();
    match PrivateKey::from_openssh(text) {
        Ok(k) => {
            // The public half is stored in clear even in encrypted keys.
            info.kind = kind_label(k.public_key());
            info.fingerprint = Some(fingerprint(k.public_key()));
            info.encrypted = k.is_encrypted();
            if !info.encrypted {
                info.comment = non_empty(k.comment().as_str_lossy());
            }
            if matches!(k.public_key().key_data(), ssh_key::public::KeyData::Dsa(_)) {
                info.supported = false;
                info.note = Some("DSA keys are obsolete and not supported".into());
            }
        }
        Err(_) => {
            info.kind = "Unknown".into();
            info.supported = false;
            info.note = Some("could not parse this OpenSSH key".into());
        }
    }
}

fn detect_pem(info: &mut KeyInfo, kind: &str, format: &str, text: &str) {
    info.format = format.into();
    info.kind = kind.into();
    // Legacy PEM encryption is marked in the headers.
    if text
        .lines()
        .take(4)
        .any(|l| l.starts_with("Proc-Type: 4,ENCRYPTED"))
    {
        info.encrypted = true;
        if info.kind.is_empty() {
            info.kind = "Encrypted".into();
        }
        return;
    }
    match russh::keys::decode_secret_key(text, None) {
        Ok(k) => {
            info.kind = kind_label(k.public_key());
            info.fingerprint = Some(fingerprint(k.public_key()));
        }
        Err(_) => {
            if info.kind.is_empty() {
                info.kind = "Unknown".into();
            }
            info.supported = false;
            info.note = Some("could not parse this key".into());
        }
    }
}

fn detect_ppk(info: &mut KeyInfo, header_rest: &str, text: &str) {
    info.format = "PuTTY".into();
    let algo = header_rest
        .split_once(':')
        .map(|(_, a)| a.trim())
        .unwrap_or("");
    info.kind = match algo {
        "ssh-ed25519" => "ED25519".into(),
        "ssh-rsa" => "RSA".into(),
        "ecdsa-sha2-nistp256" => "ECDSA P-256".into(),
        "ecdsa-sha2-nistp384" => "ECDSA P-384".into(),
        "ecdsa-sha2-nistp521" => "ECDSA P-521".into(),
        "ssh-dss" => "DSA".into(),
        "" => "Unknown".into(),
        other => other.to_uppercase(),
    };
    let header = |name: &str| {
        text.lines()
            .take(8)
            .find_map(|l| l.strip_prefix(name).map(|v| v.trim().to_string()))
    };
    info.encrypted = header("Encryption:").is_some_and(|e| e != "none");
    info.comment = header("Comment:").and_then(|c| non_empty(&c));
    if algo == "ssh-dss" {
        info.supported = false;
        info.note = Some("DSA keys are obsolete and not supported".into());
        return;
    }
    if !info.encrypted {
        match PrivateKey::from_ppk(text, None) {
            Ok(k) => {
                info.kind = kind_label(k.public_key());
                info.fingerprint = Some(fingerprint(k.public_key()));
            }
            Err(_) => {
                info.supported = false;
                info.note = Some("could not parse this PuTTY key".into());
            }
        }
    }
}

/// List the private keys in `dir`, sorted by name. A missing folder gives an
/// empty list. Only regular files directly in `dir` are considered.
pub fn list_keys(dir: &Path) -> Vec<KeyInfo> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut keys: Vec<KeyInfo> = entries
        .take(MAX_ENTRIES)
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.ends_with(".pub") || name.starts_with('.') || NOT_KEYS.contains(&name.as_str())
            {
                return None;
            }
            let path = e.path();
            // metadata() follows symlinks, so linked keys are still found.
            let meta = fs::metadata(&path).ok()?;
            if !meta.is_file() || meta.len() > MAX_KEY_BYTES {
                return None;
            }
            let bytes = read_bounded(&path, MAX_KEY_BYTES)?;
            let text = std::str::from_utf8(&bytes).ok()?;
            detect_key(&path, text)
        })
        .collect();
    keys.sort_by(|a, b| a.name.cmp(&b.name));
    keys
}

/// Key types the generator offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    Ed25519,
    Rsa(usize),
    EcdsaP256,
}

impl KeyKind {
    /// Parse the UI value: "ed25519", "rsa3072", "rsa4096" or "ecdsaP256".
    pub fn parse(s: &str) -> Result<Self, KeyError> {
        match s {
            "ed25519" => Ok(Self::Ed25519),
            "rsa3072" => Ok(Self::Rsa(3072)),
            "rsa4096" => Ok(Self::Rsa(4096)),
            "ecdsaP256" => Ok(Self::EcdsaP256),
            other => Err(KeyError::BadKind(other.chars().take(32).collect())),
        }
    }
}

/// What the UI sends to generate a key pair.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateRequest {
    pub kind: String,
    pub comment: String,
    /// Empty for no passphrase. Wiped when the request is dropped.
    pub passphrase: String,
    /// File name inside the `.ssh` folder.
    pub file_name: String,
}

impl Drop for GenerateRequest {
    fn drop(&mut self) {
        self.passphrase.zeroize();
    }
}

/// Result of a generation: where the files went and the public key line.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedKey {
    pub path: String,
    pub public_path: String,
    /// One `authorized_keys` line: algorithm, base64 key and comment.
    pub public_key: String,
    pub fingerprint: String,
    pub kind: String,
    pub encrypted: bool,
}

/// Check a key file name: plain name, safe characters, not reserved.
pub fn validate_name(name: &str) -> Result<(), KeyError> {
    let name = name.trim();
    if name.is_empty() {
        return Err(KeyError::NoName);
    }
    let ok_chars = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    if name.len() > MAX_NAME || !ok_chars || name.starts_with('.') {
        return Err(KeyError::BadName);
    }
    if name.ends_with(".pub") || NOT_KEYS.contains(&name) {
        return Err(KeyError::ReservedName(name.to_string()));
    }
    Ok(())
}

fn validate_comment(c: &str) -> Result<(), KeyError> {
    if c.chars().count() > MAX_COMMENT || c.chars().any(char::is_control) {
        return Err(KeyError::BadComment);
    }
    Ok(())
}

/// Create the `.ssh` folder if needed, owner-only on Unix.
fn ensure_dir(dir: &Path) -> Result<(), KeyError> {
    if dir.is_dir() {
        return Ok(());
    }
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir).map_err(|e| io("could not create", dir, e))
}

/// Create a new file (failing if it exists) with owner-only permissions on
/// Unix. On Windows the file inherits the ACL of the user profile folder,
/// which already limits access to the user, SYSTEM and Administrators.
fn create_new(path: &Path, private: bool) -> Result<fs::File, KeyError> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = private;
    o.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            KeyError::Exists(path.display().to_string())
        } else {
            io("could not create", path, e)
        }
    })
}

fn write_file(path: &Path, data: &[u8], private: bool) -> Result<(), KeyError> {
    let mut f = create_new(path, private)?;
    f.write_all(data)
        .and_then(|_| f.sync_all())
        .map_err(|e| io("could not write", path, e))
}

/// Generate a key pair and write `<dir>/<name>` (OpenSSH format, 0600) and
/// `<dir>/<name>.pub`. Refuses to overwrite either file.
pub fn generate_key(dir: &Path, req: &GenerateRequest) -> Result<GeneratedKey, KeyError> {
    let kind = KeyKind::parse(&req.kind)?;
    let name = req.file_name.trim();
    validate_name(name)?;
    let comment = req.comment.trim();
    validate_comment(comment)?;
    if req.passphrase.len() > MAX_PASSPHRASE {
        return Err(KeyError::BadPassphrase);
    }
    let path: PathBuf = dir.join(name);
    let public_path: PathBuf = dir.join(format!("{name}.pub"));
    for p in [&path, &public_path] {
        if fs::symlink_metadata(p).is_ok() {
            return Err(KeyError::Exists(p.display().to_string()));
        }
    }

    let key = new_key(kind, comment)?;
    let encrypted = !req.passphrase.is_empty();
    let key = if encrypted {
        key.encrypt(&mut rand::rng(), req.passphrase.as_bytes())
            .map_err(|e| KeyError::Generate(e.to_string()))?
    } else {
        key
    };
    let pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|e| KeyError::Generate(e.to_string()))?;
    let mut public = key
        .public_key()
        .to_openssh()
        .map_err(|e| KeyError::Generate(e.to_string()))?;
    // Encrypted keys keep the comment inside the encrypted part; put it on
    // the public line explicitly so both cases look the same.
    if !comment.is_empty() && !public.ends_with(comment) {
        public = format!("{public} {comment}");
    }

    ensure_dir(dir)?;
    write_file(&path, pem.as_bytes(), true)?;
    if let Err(e) = write_file(&public_path, format!("{public}\n").as_bytes(), false) {
        // Keep the pair together: do not leave a private key without its .pub.
        let _ = fs::remove_file(&path);
        return Err(e);
    }

    Ok(GeneratedKey {
        path: path.to_string_lossy().into_owned(),
        public_path: public_path.to_string_lossy().into_owned(),
        public_key: public,
        fingerprint: fingerprint(key.public_key()),
        kind: kind_label(key.public_key()),
        encrypted,
    })
}

fn new_key(kind: KeyKind, comment: &str) -> Result<PrivateKey, KeyError> {
    let gen_err = |e: ssh_key::Error| KeyError::Generate(e.to_string());
    let mut rng = rand::rng();
    let data = match kind {
        KeyKind::Ed25519 => KeypairData::from(Ed25519Keypair::random(&mut rng)),
        KeyKind::Rsa(bits) => {
            KeypairData::from(RsaKeypair::random(&mut rng, bits).map_err(gen_err)?)
        }
        KeyKind::EcdsaP256 => KeypairData::from(
            EcdsaKeypair::random(&mut rng, EcdsaCurve::NistP256).map_err(gen_err)?,
        ),
    };
    PrivateKey::new(data, comment).map_err(gen_err)
}

/// The `.ssh` folder under `home`.
pub fn ssh_dir(home: &Path) -> PathBuf {
    home.join(".ssh")
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let d = std::env::temp_dir().join(format!(
                "omnipacket_keys_{tag}_{}_{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(&d).unwrap();
            Self(d)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn req(kind: &str, name: &str, comment: &str, pass: &str) -> GenerateRequest {
        GenerateRequest {
            kind: kind.into(),
            comment: comment.into(),
            passphrase: pass.into(),
            file_name: name.into(),
        }
    }

    #[test]
    fn name_validation() {
        assert!(validate_name("id_ed25519_net3po").is_ok());
        assert!(validate_name("lab-key.2").is_ok());
        assert_eq!(validate_name("  "), Err(KeyError::NoName));
        assert_eq!(validate_name("../evil"), Err(KeyError::BadName));
        assert_eq!(validate_name("a/b"), Err(KeyError::BadName));
        assert_eq!(validate_name("a\\b"), Err(KeyError::BadName));
        assert_eq!(validate_name(".hidden"), Err(KeyError::BadName));
        assert_eq!(validate_name("has space"), Err(KeyError::BadName));
        assert_eq!(validate_name(&"a".repeat(65)), Err(KeyError::BadName));
        assert!(matches!(
            validate_name("known_hosts"),
            Err(KeyError::ReservedName(_))
        ));
        assert!(matches!(
            validate_name("id_x.pub"),
            Err(KeyError::ReservedName(_))
        ));
    }

    #[test]
    fn kind_parse() {
        assert_eq!(KeyKind::parse("ed25519"), Ok(KeyKind::Ed25519));
        assert_eq!(KeyKind::parse("rsa4096"), Ok(KeyKind::Rsa(4096)));
        assert!(KeyKind::parse("rsa1024").is_err());
    }

    #[test]
    fn generate_ed25519_and_detect() {
        let d = TempDir::new("ed");
        let dir = d.0.join(".ssh");
        let g = generate_key(&dir, &req("ed25519", "id_test", "tester@example", "")).unwrap();
        assert!(g.public_key.starts_with("ssh-ed25519 "));
        assert!(g.public_key.ends_with(" tester@example"));
        assert_eq!(g.kind, "ED25519");
        assert!(!g.encrypted);
        assert!(g.fingerprint.starts_with("SHA256:"));

        // russh can load what we wrote.
        let loaded = russh::keys::load_secret_key(&g.path, None).unwrap();
        assert_eq!(fingerprint(loaded.public_key()), g.fingerprint);

        let keys = list_keys(&dir);
        assert_eq!(keys.len(), 1);
        let k = &keys[0];
        assert_eq!(k.name, "id_test");
        assert_eq!(k.kind, "ED25519");
        assert_eq!(k.format, "OpenSSH");
        assert_eq!(k.comment.as_deref(), Some("tester@example"));
        assert_eq!(k.fingerprint.as_deref(), Some(g.fingerprint.as_str()));
        assert!(!k.encrypted && k.supported);
    }

    #[test]
    fn generate_encrypted_ecdsa() {
        let d = TempDir::new("ec");
        let g = generate_key(&d.0, &req("ecdsaP256", "id_ec", "ops", "correct horse")).unwrap();
        assert!(g.encrypted);
        assert_eq!(g.kind, "ECDSA P-256");
        assert!(g.public_key.ends_with(" ops"));
        assert!(russh::keys::load_secret_key(&g.path, None).is_err());
        let k = russh::keys::load_secret_key(&g.path, Some("correct horse")).unwrap();
        assert_eq!(fingerprint(k.public_key()), g.fingerprint);

        let keys = list_keys(&d.0);
        assert_eq!(keys.len(), 1);
        assert!(keys[0].encrypted);
        // Fingerprint comes from the clear public half; comment from .pub.
        assert_eq!(keys[0].fingerprint.as_deref(), Some(g.fingerprint.as_str()));
        assert_eq!(keys[0].comment.as_deref(), Some("ops"));
    }

    #[test]
    fn generate_rsa() {
        let d = TempDir::new("rsa");
        let g = generate_key(&d.0, &req("rsa3072", "id_rsa_t", "", "")).unwrap();
        assert_eq!(g.kind, "RSA 3072");
        assert!(g.public_key.starts_with("ssh-rsa "));
        russh::keys::load_secret_key(&g.path, None).unwrap();
    }

    #[test]
    fn refuses_overwrite() {
        let d = TempDir::new("ow");
        fs::write(d.0.join("taken"), b"x").unwrap();
        assert!(matches!(
            generate_key(&d.0, &req("ed25519", "taken", "", "")),
            Err(KeyError::Exists(_))
        ));
        assert_eq!(fs::read(d.0.join("taken")).unwrap(), b"x");
        // An existing .pub also blocks, and no private key is left behind.
        fs::write(d.0.join("other.pub"), b"y").unwrap();
        assert!(matches!(
            generate_key(&d.0, &req("ed25519", "other", "", "")),
            Err(KeyError::Exists(_))
        ));
        assert!(!d.0.join("other").exists());
        // Second generation with the same name fails.
        generate_key(&d.0, &req("ed25519", "fresh", "", "")).unwrap();
        assert!(matches!(
            generate_key(&d.0, &req("ed25519", "fresh", "", "")),
            Err(KeyError::Exists(_))
        ));
    }

    #[test]
    fn rejects_bad_input() {
        let d = TempDir::new("bad");
        assert!(matches!(
            generate_key(&d.0, &req("ed25519", "k", "two\nlines", "")),
            Err(KeyError::BadComment)
        ));
        assert!(matches!(
            generate_key(&d.0, &req("dsa", "k", "", "")),
            Err(KeyError::BadKind(_))
        ));
        assert!(matches!(
            generate_key(&d.0, &req("ed25519", "../k", "", "")),
            Err(KeyError::BadName)
        ));
        let long = "p".repeat(MAX_PASSPHRASE + 1);
        assert!(matches!(
            generate_key(&d.0, &req("ed25519", "k", "", &long)),
            Err(KeyError::BadPassphrase)
        ));
        assert!(!d.0.join("k").exists());
    }

    #[cfg(unix)]
    #[test]
    fn permissions_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let d = TempDir::new("perm");
        let dir = d.0.join("new_ssh");
        let g = generate_key(&dir, &req("ed25519", "id_p", "", "")).unwrap();
        let mode = |p: &str| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&g.path), 0o600);
        assert_eq!(mode(&g.public_path), 0o644);
        assert_eq!(mode(dir.to_str().unwrap()), 0o700);
    }

    #[test]
    fn detects_pem_formats_and_skips_others() {
        let d = TempDir::new("det");
        let k = new_key(KeyKind::EcdsaP256, "").unwrap();
        let mut pkcs8 = Vec::new();
        russh::keys::encode_pkcs8_pem(&k, &mut pkcs8).unwrap();
        fs::write(d.0.join("p8key"), &pkcs8).unwrap();
        fs::write(
            d.0.join("legacy_rsa"),
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n",
        )
        .unwrap();
        fs::write(
            d.0.join("enc_p8"),
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
        )
        .unwrap();
        fs::write(
            d.0.join("old.ppk"),
            "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: aes256-cbc\nComment: lab key\nPublic-Lines: 2\n",
        )
        .unwrap();
        fs::write(
            d.0.join("dsa"),
            "-----BEGIN DSA PRIVATE KEY-----\nAAAA\n-----END DSA PRIVATE KEY-----\n",
        )
        .unwrap();
        fs::write(
            d.0.join("broken"),
            "-----BEGIN OPENSSH PRIVATE KEY-----\nnot base64\n-----END OPENSSH PRIVATE KEY-----\n",
        )
        .unwrap();
        // Not keys.
        fs::write(d.0.join("known_hosts"), "host ssh-ed25519 AAAA\n").unwrap();
        fs::write(d.0.join("config"), "Host *\n").unwrap();
        fs::write(d.0.join("notes.txt"), "hello\n").unwrap();
        fs::write(d.0.join("id_x.pub"), "ssh-ed25519 AAAA c\n").unwrap();
        let mut big = b"-----BEGIN OPENSSH PRIVATE KEY-----\n".to_vec();
        big.resize(MAX_KEY_BYTES as usize + 10, b'A');
        fs::write(d.0.join("huge"), &big).unwrap();
        fs::write(d.0.join("binary"), [0xff, 0xfe, 0x00, 0x01]).unwrap();
        fs::create_dir(d.0.join("subdir")).unwrap();

        let keys = list_keys(&d.0);
        let names: Vec<&str> = keys.iter().map(|k| k.name.as_str()).collect();
        assert_eq!(
            names,
            ["broken", "dsa", "enc_p8", "legacy_rsa", "old.ppk", "p8key"]
        );
        let by = |n: &str| keys.iter().find(|k| k.name == n).unwrap();

        let p8 = by("p8key");
        assert_eq!(
            (p8.format.as_str(), p8.kind.as_str()),
            ("PKCS#8", "ECDSA P-256")
        );
        assert_eq!(
            p8.fingerprint.as_deref(),
            Some(fingerprint(k.public_key()).as_str())
        );
        assert!(p8.supported && !p8.encrypted);

        let legacy = by("legacy_rsa");
        assert_eq!(
            (legacy.format.as_str(), legacy.kind.as_str()),
            ("PEM", "RSA")
        );
        assert!(legacy.encrypted && legacy.supported);

        assert!(by("enc_p8").encrypted);

        let ppk = by("old.ppk");
        assert_eq!(ppk.format, "PuTTY");
        assert_eq!(ppk.kind, "ED25519");
        assert!(ppk.encrypted && ppk.supported);
        assert_eq!(ppk.comment.as_deref(), Some("lab key"));

        assert!(!by("dsa").supported);
        assert!(!by("broken").supported);
    }

    #[test]
    fn missing_folder_is_empty() {
        assert!(list_keys(Path::new("/nonexistent/omnipacket/ssh")).is_empty());
    }
}
