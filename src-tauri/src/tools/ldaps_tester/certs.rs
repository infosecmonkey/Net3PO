//! Loading trust certificates from PEM, DER (.cer/.crt/.der) and PKCS#12
//! (.p12/.pfx) files, and a readable summary of a certificate.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

use super::core::LdapsError;

/// Largest certificate file read. Real CA bundles are a few hundred KB.
pub const MAX_CERT_FILE: u64 = 1024 * 1024;

/// Certificate file formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CertFormat {
    /// Base64 text with BEGIN CERTIFICATE blocks (may hold a whole chain).
    Pem,
    /// Binary DER (what Windows usually exports as .cer).
    Der,
    /// PKCS#12 bundle (.p12 / .pfx); only the certificates in it are used.
    Pkcs12,
}

impl CertFormat {
    /// Short label for the log.
    pub fn label(self) -> &'static str {
        match self {
            CertFormat::Pem => "PEM",
            CertFormat::Der => "DER",
            CertFormat::Pkcs12 => "PKCS#12",
        }
    }
}

/// Work out the format from the extension and, when that is ambiguous, the
/// content. `.cer` and `.crt` files are PEM or DER depending on who exported them.
pub fn detect(path: &Path, data: &[u8]) -> CertFormat {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext == "p12" || ext == "pfx" {
        return CertFormat::Pkcs12;
    }
    if data.windows(10).any(|w| w == b"-----BEGIN") {
        return CertFormat::Pem;
    }
    if X509Certificate::from_der(data).is_ok() {
        return CertFormat::Der;
    }
    CertFormat::Pkcs12
}

/// Read a certificate file and return its format and certificates.
pub fn load(
    path: &Path,
    forced: Option<CertFormat>,
    p12_password: Option<&str>,
) -> Result<(CertFormat, Vec<CertificateDer<'static>>), LdapsError> {
    let shown = path.display();
    let meta = std::fs::metadata(path)
        .map_err(|e| LdapsError::new(format!("cannot read {shown}: {e}")))?;
    if meta.len() > MAX_CERT_FILE {
        return Err(LdapsError::new(format!(
            "{shown} is larger than 1 MB; certificate files are much smaller"
        )));
    }
    let data =
        std::fs::read(path).map_err(|e| LdapsError::new(format!("cannot read {shown}: {e}")))?;
    let format = forced.unwrap_or_else(|| detect(path, &data));
    let certs =
        parse(&data, format, p12_password).map_err(|e| LdapsError::new(format!("{shown}: {e}")))?;
    Ok((format, certs))
}

/// Parse certificate bytes in a known format.
pub fn parse(
    data: &[u8],
    format: CertFormat,
    p12_password: Option<&str>,
) -> Result<Vec<CertificateDer<'static>>, String> {
    match format {
        CertFormat::Pem => {
            let certs: Vec<_> = CertificateDer::pem_slice_iter(data)
                .collect::<Result<_, _>>()
                .map_err(|e| format!("invalid PEM: {e:?}"))?;
            if certs.is_empty() {
                return Err("no CERTIFICATE blocks found".into());
            }
            Ok(certs)
        }
        CertFormat::Der => {
            X509Certificate::from_der(data).map_err(|e| format!("not a DER certificate: {e}"))?;
            Ok(vec![CertificateDer::from(data.to_vec())])
        }
        CertFormat::Pkcs12 => load_pkcs12(data, p12_password),
    }
}

fn load_pkcs12(
    data: &[u8],
    password: Option<&str>,
) -> Result<Vec<CertificateDer<'static>>, String> {
    let open = |pw: &str| {
        p12_keystore::Pkcs12Archive::from_pkcs12(data, pw).map_err(|e| {
            let msg = e.to_string();
            if msg.to_ascii_lowercase().contains("mac") {
                format!("cannot open PKCS#12: {msg} (wrong password?)")
            } else {
                format!("cannot open PKCS#12: {msg}")
            }
        })
    };
    let archive = match password.filter(|p| !p.is_empty()) {
        Some(pw) => open(pw)?,
        // Many CA exports use an empty password, so try that before asking.
        None => open("").map_err(|_| {
            "the PKCS#12 file is password protected; enter its password".to_string()
        })?,
    };
    let certs: Vec<_> = archive
        .certs
        .iter()
        .map(|bag| CertificateDer::from(bag.cert.as_der().to_vec()))
        .collect();
    if certs.is_empty() {
        return Err("the PKCS#12 file holds no certificates".into());
    }
    Ok(certs)
}

/// SHA-256 fingerprint as colon-separated hex.
pub fn sha256_fingerprint(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Names the certificate is valid for (DNS and IP SANs).
pub fn subject_alt_names(cert: &X509Certificate) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                GeneralName::DNSName(d) => out.push(format!("DNS:{d}")),
                GeneralName::IPAddress(ip) => {
                    if let Ok(b) = <[u8; 4]>::try_from(*ip) {
                        out.push(format!("IP:{}", Ipv4Addr::from(b)));
                    } else if let Ok(b) = <[u8; 16]>::try_from(*ip) {
                        out.push(format!("IP:{}", Ipv6Addr::from(b)));
                    }
                }
                _ => {}
            }
        }
    }
    out
}

/// A multi-line summary of one certificate. `now` is Unix seconds.
pub fn describe(der: &[u8], now: i64) -> Vec<String> {
    let mut lines = Vec::new();
    match X509Certificate::from_der(der) {
        Ok((_, cert)) => {
            let validity = cert.validity();
            let status = if validity.not_after.timestamp() < now {
                "EXPIRED"
            } else if validity.not_before.timestamp() > now {
                "NOT YET VALID"
            } else {
                "valid now"
            };
            let is_ca = cert
                .basic_constraints()
                .ok()
                .flatten()
                .map(|bc| bc.value.ca)
                .unwrap_or(false);
            let self_signed = cert.subject() == cert.issuer();
            lines.push(format!("Subject : {}", cert.subject()));
            lines.push(format!("Issuer  : {}", cert.issuer()));
            lines.push(format!(
                "Valid   : {} -> {} ({status})",
                validity.not_before, validity.not_after
            ));
            let sans = subject_alt_names(&cert);
            if !sans.is_empty() {
                lines.push(format!("SANs    : {}", sans.join(", ")));
            }
            lines.push(format!(
                "Type    : {}{}",
                if is_ca {
                    "CA certificate"
                } else {
                    "end-entity certificate"
                },
                if self_signed { ", self-signed" } else { "" }
            ));
            lines.push(format!("SHA-256 : {}", sha256_fingerprint(der)));
        }
        Err(e) => lines.push(format!("(could not parse certificate: {e})")),
    }
    lines
}
