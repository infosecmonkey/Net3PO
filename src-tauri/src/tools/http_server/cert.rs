//! HTTPS certificates: a self-signed certificate generated with rcgen and kept
//! in the app data folder (owner-only permissions on Unix), or a PEM / PFX
//! certificate and key chosen by the user, read with the certificate
//! converter's loader. Builds the rustls server config on the ring provider.

use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::Serialize;
use x509_parser::prelude::*;

use crate::tools::cert_convert::core as convert;
use crate::tools::ldaps_tester::certs::{sha256_fingerprint, subject_alt_names};

/// Largest certificate or key file read.
const MAX_FILE: u64 = 1024 * 1024;
/// Most SANs put in the self-signed certificate.
const MAX_SANS: usize = 40;
/// Self-signed validity in days. Under 398 days so browsers that cap
/// lifetimes still show the usual self-signed warning, not a lifetime error.
const VALID_DAYS: i64 = 397;

pub const CERT_FILE: &str = "cert.pem";
pub const KEY_FILE: &str = "key.pem";

/// A certificate chain and its private key, ready for rustls.
pub struct Identity {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("chain", &self.chain.len())
            .finish_non_exhaustive()
    }
}

/// What the UI shows about the certificate in use.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CertInfo {
    pub subject: String,
    pub fingerprint: String,
    pub sans: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    /// Certificates in the chain (1 for self-signed).
    pub chain_len: usize,
}

/// Names for the self-signed certificate: `localhost`, the hostname (and
/// its short form), loopback and the given interface addresses.
pub fn default_names(hostname: &str, ips: &[IpAddr]) -> (Vec<String>, Vec<IpAddr>) {
    let mut dns = vec!["localhost".to_string()];
    let host = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
    if valid_dns(&host) && !dns.contains(&host) {
        dns.push(host.clone());
        if let Some((short, _)) = host.split_once('.')
            && valid_dns(short)
            && !dns.iter().any(|d| d == short)
        {
            dns.push(short.to_string());
        }
    }
    let mut addrs: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()];
    for ip in ips {
        if !addrs.contains(ip) && addrs.len() + dns.len() < MAX_SANS {
            addrs.push(*ip);
        }
    }
    (dns, addrs)
}

fn valid_dns(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}

/// Generate a self-signed ECDSA P-256 server certificate. Returns
/// (certificate PEM, private key PEM).
pub fn generate(dns: &[String], ips: &[IpAddr], now_unix: i64) -> Result<(String, String), String> {
    let mut params = CertificateParams::default();
    let cn = dns
        .iter()
        .find(|d| *d != "localhost")
        .cloned()
        .unwrap_or_else(|| "localhost".to_string());
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    dn.push(DnType::OrganizationName, "Net3PO HTTP Server (self-signed)");
    params.distinguished_name = dn;
    for d in dns {
        let name = d
            .clone()
            .try_into()
            .map_err(|e| format!("bad DNS name {d}: {e}"))?;
        params.subject_alt_names.push(SanType::DnsName(name));
    }
    for ip in ips {
        params.subject_alt_names.push(SanType::IpAddress(*ip));
    }
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let (y, m, d) = ymd(now_unix - 86_400)?;
    params.not_before = rcgen::date_time_ymd(y, m, d);
    let (y, m, d) = ymd(now_unix + VALID_DAYS * 86_400)?;
    params.not_after = rcgen::date_time_ymd(y, m, d);
    let key = KeyPair::generate().map_err(|e| format!("key generation failed: {e}"))?;
    let cert = params
        .self_signed(&key)
        .map_err(|e| format!("certificate generation failed: {e}"))?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// UTC calendar date of a Unix time.
fn ymd(unix: i64) -> Result<(i32, u8, u8), String> {
    let ts = jiff::Timestamp::from_second(unix).map_err(|e| e.to_string())?;
    let d = ts.to_zoned(jiff::tz::TimeZone::UTC).date();
    Ok((d.year() as i32, d.month() as u8, d.day() as u8))
}

/// Write a file readable by the owner only (0600 on Unix). Replaces any
/// existing file.
fn write_private(path: &Path, data: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp)
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    f.write_all(data)
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    drop(f);
    fs::rename(&tmp, path).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// Generate a new self-signed certificate into `dir`, replacing any old one.
pub fn regenerate(dir: &Path, dns: &[String], ips: &[IpAddr], now_unix: i64) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    let (cert, key) = generate(dns, ips, now_unix)?;
    write_private(&dir.join(KEY_FILE), key.as_bytes())?;
    write_private(&dir.join(CERT_FILE), cert.as_bytes())?;
    Ok(())
}

/// Load the self-signed certificate from `dir`.
pub fn load_stored(dir: &Path) -> Result<Identity, String> {
    let cert = read_bounded(&dir.join(CERT_FILE))?;
    let key = read_bounded(&dir.join(KEY_FILE))?;
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert)
        .collect::<Result<_, _>>()
        .map_err(|_| "the stored certificate is damaged; regenerate it".to_string())?;
    let key = PrivateKeyDer::from_pem_slice(&key)
        .map_err(|_| "the stored key is damaged; regenerate it".to_string())?;
    if chain.is_empty() {
        return Err("the stored certificate is empty; regenerate it".into());
    }
    Ok(Identity { chain, key })
}

/// Paths of the stored certificate files.
pub fn stored_paths(dir: &Path) -> (PathBuf, PathBuf) {
    (dir.join(CERT_FILE), dir.join(KEY_FILE))
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, String> {
    let meta = fs::metadata(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if meta.len() > MAX_FILE {
        return Err(format!("{} is larger than 1 MB", path.display()));
    }
    fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

/// Load a user certificate and key: a PEM or DER certificate (chain) plus a
/// key file, or a PFX holding both (then `key_path` may be empty).
pub fn load_custom(cert_path: &str, key_path: &str, password: &str) -> Result<Identity, String> {
    if cert_path.trim().is_empty() {
        return Err("choose a certificate file".into());
    }
    let mut inputs = vec![convert::Input {
        name: file_name(cert_path),
        data: read_bounded(Path::new(cert_path))?,
    }];
    if !key_path.trim().is_empty() {
        inputs.push(convert::Input {
            name: file_name(key_path),
            data: read_bounded(Path::new(key_path))?,
        });
    }
    from_inputs(&inputs, password)
}

fn file_name(p: &str) -> String {
    Path::new(p)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.to_string())
}

/// Pick the leaf, its chain and the matching key from parsed inputs.
pub fn from_inputs(inputs: &[convert::Input], password: &str) -> Result<Identity, String> {
    let parsed = convert::parse(inputs, password);
    if parsed.wrong_password {
        return Err("wrong password for the key or PFX".into());
    }
    if parsed.certs.is_empty() {
        return Err(if parsed.needs_password {
            "the PFX is password protected; enter its password".into()
        } else {
            "no certificate found in the chosen file".into()
        });
    }
    if parsed.keys.is_empty() {
        return Err(if parsed.needs_password {
            "the key is encrypted; enter its password".into()
        } else {
            "no private key found: choose the key file, or a PFX that holds one".into()
        });
    }
    let order = convert::chain(&parsed).order;
    let leaf = *order
        .first()
        .ok_or("could not order the certificate chain")?;
    let key = parsed
        .keys
        .iter()
        .find(|k| convert::key_matches(&parsed.certs, &k.value).contains(&leaf))
        .ok_or("the private key does not match the certificate")?;
    let chain = order
        .iter()
        .map(|i| CertificateDer::from(parsed.certs[*i].value.clone()))
        .collect();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.value.pkcs8.clone()));
    Ok(Identity { chain, key })
}

/// Describe the leaf certificate of an identity.
pub fn info(id: &Identity) -> Result<CertInfo, String> {
    let leaf = id.chain.first().ok_or("empty certificate chain")?;
    let (_, c) = X509Certificate::from_der(leaf.as_ref())
        .map_err(|e| format!("cannot parse the certificate: {e}"))?;
    Ok(CertInfo {
        subject: c.subject().to_string(),
        fingerprint: sha256_fingerprint(leaf.as_ref()),
        sans: subject_alt_names(&c),
        not_before: c.validity().not_before.to_string(),
        not_after: c.validity().not_after.to_string(),
        chain_len: id.chain.len(),
    })
}

/// A rustls server config for an identity, ring provider, HTTP/1.1 ALPN.
pub fn server_config(id: Identity) -> Result<Arc<rustls::ServerConfig>, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(id.chain, id.key)
        .map_err(|e| format!("certificate or key not usable for TLS: {e}"))?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_765_000_000;

    fn temp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("net3po_http_cert_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn names_include_host_and_ips() {
        let ips: Vec<IpAddr> = vec![
            "192.0.2.10".parse().unwrap(),
            "2001:db8::5".parse().unwrap(),
        ];
        let (dns, addrs) = default_names("Lab-Host.example.com.", &ips);
        assert_eq!(dns, ["localhost", "lab-host.example.com", "lab-host"]);
        assert!(addrs.contains(&"127.0.0.1".parse().unwrap()));
        assert!(addrs.contains(&ips[0]));
        assert!(addrs.contains(&ips[1]));
        let (dns, _) = default_names("bad host!", &[]);
        assert_eq!(dns, ["localhost"]);
    }

    #[test]
    fn generated_cert_roundtrips() {
        let ips: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap(), "192.0.2.10".parse().unwrap()];
        let dns = vec!["localhost".to_string(), "lab.example.com".to_string()];
        let dir = temp("gen");
        regenerate(&dir, &dns, &ips, NOW).unwrap();
        let id = load_stored(&dir).unwrap();
        let i = info(&id).unwrap();
        assert!(i.subject.contains("CN=lab.example.com"), "{}", i.subject);
        assert!(i.sans.contains(&"DNS:localhost".to_string()));
        assert!(i.sans.contains(&"IP:192.0.2.10".to_string()));
        assert_eq!(i.fingerprint.len(), 32 * 3 - 1);
        assert_eq!(i.chain_len, 1);
        server_config(id).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join(KEY_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let mode = fs::metadata(dir.join(CERT_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // Regenerating gives a different certificate.
        let before = i.fingerprint;
        regenerate(&dir, &dns, &ips, NOW).unwrap();
        let after = info(&load_stored(&dir).unwrap()).unwrap().fingerprint;
        assert_ne!(before, after);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn custom_pem_pair_loads_through_the_converter() {
        let (cert, key) = generate(&["localhost".into()], &[], NOW).unwrap();
        let inputs = vec![
            convert::Input {
                name: "server.crt".into(),
                data: cert.clone().into_bytes(),
            },
            convert::Input {
                name: "server.key".into(),
                data: key.into_bytes(),
            },
        ];
        let id = from_inputs(&inputs, "").unwrap();
        assert_eq!(id.chain.len(), 1);
        server_config(id).unwrap();

        // Certificate without a key.
        let only = vec![convert::Input {
            name: "server.crt".into(),
            data: cert.into_bytes(),
        }];
        assert!(
            from_inputs(&only, "")
                .unwrap_err()
                .contains("no private key")
        );

        // A key from a different certificate.
        let (cert2, _) = generate(&["localhost".into()], &[], NOW).unwrap();
        let (_, key2) = generate(&["localhost".into()], &[], NOW).unwrap();
        let mismatch = vec![
            convert::Input {
                name: "a.crt".into(),
                data: cert2.into_bytes(),
            },
            convert::Input {
                name: "b.key".into(),
                data: key2.into_bytes(),
            },
        ];
        assert!(
            from_inputs(&mismatch, "")
                .unwrap_err()
                .contains("does not match")
        );
    }

    #[test]
    fn missing_files_are_errors() {
        assert!(load_custom("", "", "").is_err());
        assert!(load_stored(&temp("none")).is_err());
    }
}
