//! The test itself. Progress goes to a sink as leveled lines, so the panel can
//! color them and copy or export the log. No Tauri types here.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ldap3::exop::{WhoAmI, WhoAmIResp};
use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry, SearchOptions, StdStream};
use rustls::pki_types::CertificateDer;
use rustls::{CertificateError, ClientConfig, Error as TlsError, RootCertStore};
use serde::{Deserialize, Serialize};

use super::certs::{self, CertFormat};
use super::verify::{Observed, Outcome, RecordingVerifier};

/// Most certificate files one test loads.
pub const MAX_CERT_FILES: usize = 20;
/// Largest search size limit sent to the server.
pub const MAX_SEARCH_LIMIT: i32 = 500;
/// Longest attribute value shown; longer values are cut.
pub const MAX_VALUE_CHARS: usize = 1000;
/// Most values shown per attribute.
pub const MAX_VALUES_PER_ATTR: usize = 50;
/// Timeout bounds in seconds.
pub const MAX_TIMEOUT_SECS: u64 = 120;

/// An error that ends the test, with a message for the log.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct LdapsError(String);

impl LdapsError {
    /// Build an error from a message.
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

/// How a log line is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// A numbered step heading.
    Step,
    Ok,
    Warn,
    Info,
    /// Certificate or entry detail lines, indented under an Info line.
    Detail,
    Fail,
}

/// Search scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SearchScope {
    Base,
    One,
    #[default]
    Sub,
}

/// Optional test search.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchParams {
    pub base: String,
    pub filter: String,
    #[serde(default)]
    pub scope: SearchScope,
    #[serde(default)]
    pub attrs: Vec<String>,
    pub limit: i32,
}

/// Everything the panel sends for one test.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestOptions {
    pub host: String,
    pub port: Option<u16>,
    pub starttls: bool,
    #[serde(default)]
    pub certs: Vec<PathBuf>,
    pub cert_format: Option<CertFormat>,
    pub p12_password: Option<String>,
    pub system_roots: bool,
    pub tls_name: Option<String>,
    pub insecure: bool,
    /// `None` or empty means an anonymous bind.
    pub bind_dn: Option<String>,
    #[serde(default)]
    pub password: String,
    pub allow_empty_password: bool,
    pub whoami: bool,
    pub search: Option<SearchParams>,
    pub timeout_secs: u64,
}

/// Receives log lines.
pub type Sink<'s> = dyn FnMut(Level, String) + Send + 's;

struct Out<'a, 's> {
    sink: &'a mut Sink<'s>,
    step: u8,
    now: i64,
}

impl Out<'_, '_> {
    fn emit(&mut self, level: Level, text: impl Into<String>) {
        (self.sink)(level, text.into());
    }
    fn step(&mut self, title: &str) {
        self.step += 1;
        let line = format!("[{}] {title}", self.step);
        self.emit(Level::Step, line);
    }
    fn ok(&mut self, t: impl Into<String>) {
        self.emit(Level::Ok, t);
    }
    fn warn(&mut self, t: impl Into<String>) {
        self.emit(Level::Warn, t);
    }
    fn info(&mut self, t: impl Into<String>) {
        self.emit(Level::Info, t);
    }
    fn cert(&mut self, der: &[u8]) {
        for line in certs::describe(der, self.now) {
            self.emit(Level::Detail, line);
        }
    }
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Default port for the mode.
pub fn default_port(starttls: bool) -> u16 {
    if starttls { 389 } else { 636 }
}

/// Check the options before anything goes on the wire. Returns the bind
/// credentials, or `None` for an anonymous bind.
pub fn validate(opts: &TestOptions) -> Result<Option<(String, String)>, LdapsError> {
    if opts.host.trim().is_empty() {
        return Err(LdapsError::new("enter the server host name or IP address"));
    }
    if opts
        .host
        .trim()
        .chars()
        .any(|c| c.is_whitespace() || c == '/')
    {
        return Err(LdapsError::new(
            "the host must be a name or IP address, not a URL",
        ));
    }
    if opts.port == Some(0) {
        return Err(LdapsError::new("port must be between 1 and 65535"));
    }
    if opts.certs.len() > MAX_CERT_FILES {
        return Err(LdapsError::new(format!(
            "load at most {MAX_CERT_FILES} certificate files"
        )));
    }
    match opts.bind_dn.as_deref().map(str::trim) {
        Some(dn) if !dn.is_empty() => {
            if opts.password.is_empty() && !opts.allow_empty_password {
                return Err(LdapsError::new(
                    "empty password: the server would accept this as an unauthenticated bind \
                     without checking credentials (turn on Allow empty password to send it anyway)",
                ));
            }
            Ok(Some((dn.to_string(), opts.password.clone())))
        }
        _ => Ok(None),
    }
}

/// Run the whole test.
pub async fn run(opts: &TestOptions, sink: &mut Sink<'_>) -> Result<(), LdapsError> {
    let mut out = Out {
        sink,
        step: 0,
        now: now_secs(),
    };
    let bind = validate(opts)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let host = opts.host.trim();
    let port = opts.port.unwrap_or(default_port(opts.starttls));
    let timeout = Duration::from_secs(opts.timeout_secs.clamp(1, MAX_TIMEOUT_SECS));
    let mode = if opts.starttls {
        "LDAP + StartTLS"
    } else {
        "LDAPS"
    };
    out.info(format!("Target: {host}:{port} ({mode})"));

    // Trust anchors.
    out.step("Loading trust anchors");
    let mut roots = RootCertStore::empty();
    let mut pinned = Vec::new();
    for path in &opts.certs {
        let p = path.clone();
        let format = opts.cert_format;
        let pw = opts.p12_password.clone();
        let (format, list) =
            tokio::task::spawn_blocking(move || certs::load(&p, format, pw.as_deref()))
                .await
                .map_err(|e| LdapsError::new(e.to_string()))??;
        out.ok(format!(
            "{} ({}, {} certificate{})",
            path.display(),
            format.label(),
            list.len(),
            if list.len() == 1 { "" } else { "s" }
        ));
        for (i, c) in list.iter().enumerate() {
            out.info(format!("#{}", i + 1));
            out.cert(c);
        }
        let (_, ignored) = roots.add_parsable_certificates(list.iter().cloned());
        if ignored > 0 {
            out.warn(format!(
                "{ignored} certificate(s) could not be used as trust anchors (kept for pinning)"
            ));
        }
        pinned.extend(list);
    }
    if opts.system_roots || opts.certs.is_empty() {
        let res = tokio::task::spawn_blocking(rustls_native_certs::load_native_certs)
            .await
            .map_err(|e| LdapsError::new(e.to_string()))?;
        let (added, _) = roots.add_parsable_certificates(res.certs);
        out.ok(format!("System trust store: {added} root certificates"));
        for e in res.errors.iter().take(5) {
            out.warn(format!("system store: {e}"));
        }
    }
    if opts.insecure {
        out.warn(
            "skip verification is on: the server certificate will be accepted even if untrusted",
        );
    }

    // TCP.
    out.step("TCP connection");
    let stream = tcp_connect(&mut out, host, port, timeout).await?;

    // TLS.
    out.step(if opts.starttls {
        "StartTLS negotiation and certificate check"
    } else {
        "TLS handshake and certificate check"
    });
    let tls_name = opts
        .tls_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(host)
        .to_string();
    if tls_name != host {
        out.info(format!("verifying certificate against name: {tls_name}"));
    }
    let verifier = Arc::new(RecordingVerifier::new(
        roots,
        pinned,
        opts.insecure,
        provider.clone(),
    ));
    let observed = verifier.observed.clone();
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| LdapsError::new(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    let settings = LdapConnSettings::new()
        .set_conn_timeout(timeout)
        .set_config(Arc::new(config))
        .set_starttls(opts.starttls)
        .set_std_stream(StdStream::Tcp(stream));
    // The URL host only drives SNI and the certificate name check; the TCP
    // stream is already connected to the real address.
    let url = format!(
        "{}://{}:{port}",
        if opts.starttls { "ldap" } else { "ldaps" },
        url_host(&tls_name)
    );

    let started = Instant::now();
    let conn = tokio::time::timeout(timeout, LdapConnAsync::with_settings(settings, &url)).await;
    let seen = observed.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some(seen) = &seen {
        report_chain(&mut out, seen);
    }
    let conn = match conn {
        Ok(c) => c,
        Err(_) => {
            return Err(LdapsError::new(format!(
                "no TLS answer within {} s; check that this port speaks {}",
                timeout.as_secs(),
                if opts.starttls {
                    "LDAP with StartTLS"
                } else {
                    "LDAPS"
                }
            )));
        }
    };
    let (conn, mut ldap) = match conn {
        Ok(pair) => pair,
        Err(e) => {
            if let Some(Observed {
                outcome: Outcome::Failed { error },
                chain,
                ..
            }) = &seen
            {
                explain_tls_failure(&mut out, error, chain, &tls_name);
                return Err(LdapsError::new(format!(
                    "certificate verification failed: {error}"
                )));
            }
            if seen.is_none() {
                out.warn("the server never presented a certificate");
                if opts.starttls {
                    out.info("check that the server supports StartTLS on this port");
                } else {
                    out.info("check that this port speaks LDAPS (TLS), not plain LDAP (try StartTLS on 389)");
                    out.info("on Active Directory, LDAPS only works once the DC has a server certificate");
                }
            }
            return Err(LdapsError::new(format!("TLS/LDAP connection failed: {e}")));
        }
    };
    ldap3::drive!(conn);
    out.ok(format!(
        "secure connection established in {} ms",
        started.elapsed().as_millis()
    ));

    // Bind.
    out.step("Bind");
    let (dn, pw) = match &bind {
        Some((dn, pw)) => {
            out.info(format!("simple bind as {dn}"));
            (dn.as_str(), pw.as_str())
        }
        None => {
            out.info("anonymous bind (no bind DN)");
            ("", "")
        }
    };
    let started = Instant::now();
    let res = ldap
        .with_timeout(timeout)
        .simple_bind(dn, pw)
        .await
        .map_err(|e| LdapsError::new(format!("bind request failed: {e}")))?;
    if res.rc != 0 {
        return Err(LdapsError::new(format!(
            "bind rejected: {}",
            describe_ldap_result(res.rc, &res.text)
        )));
    }
    out.ok(format!(
        "bind successful in {} ms",
        started.elapsed().as_millis()
    ));

    if opts.whoami {
        out.step("WhoAmI");
        match ldap
            .with_timeout(timeout)
            .extended(WhoAmI)
            .await
            .and_then(|r| r.success())
        {
            Ok((exop, _)) => {
                let resp: WhoAmIResp = exop.parse();
                let id = if resp.authzid.is_empty() {
                    "(anonymous)".into()
                } else {
                    resp.authzid
                };
                out.ok(format!("authorization identity: {}", clip(&id)));
            }
            Err(e) => out.warn(format!("WhoAmI failed: {e}")),
        }
    }

    if let Some(s) = &opts.search {
        search(&mut out, &mut ldap, s, timeout).await?;
    }

    let _ = tokio::time::timeout(timeout, ldap.unbind()).await;
    Ok(())
}

async fn search(
    out: &mut Out<'_, '_>,
    ldap: &mut ldap3::Ldap,
    s: &SearchParams,
    timeout: Duration,
) -> Result<(), LdapsError> {
    out.step("Test search");
    let filter = if s.filter.trim().is_empty() {
        "(objectClass=*)"
    } else {
        s.filter.trim()
    };
    let scope_name = match s.scope {
        SearchScope::Base => "base",
        SearchScope::One => "one level",
        SearchScope::Sub => "subtree",
    };
    out.info(format!(
        "base: {}  filter: {filter}  scope: {scope_name}",
        s.base
    ));
    let scope = match s.scope {
        SearchScope::Base => Scope::Base,
        SearchScope::One => Scope::OneLevel,
        SearchScope::Sub => Scope::Subtree,
    };
    let attrs: Vec<&str> = s
        .attrs
        .iter()
        .map(|a| a.trim())
        .filter(|a| !a.is_empty())
        .collect();
    let attrs = if attrs.is_empty() { vec!["*"] } else { attrs };
    let limit = s.limit.clamp(1, MAX_SEARCH_LIMIT);
    let res = ldap
        .with_timeout(timeout)
        .with_search_options(SearchOptions::new().sizelimit(limit))
        .search(s.base.trim(), scope, filter, attrs)
        .await
        .map_err(|e| LdapsError::new(format!("search request failed: {e}")))?;
    let (entries, result) = (res.0, res.1);
    // rc 4 is sizeLimitExceeded, which is expected with a limit.
    if result.rc != 0 && result.rc != 4 {
        return Err(LdapsError::new(format!(
            "search failed: {}",
            describe_ldap_result(result.rc, &result.text)
        )));
    }
    out.ok(format!(
        "{} entr{} returned{}",
        entries.len(),
        if entries.len() == 1 { "y" } else { "ies" },
        if result.rc == 4 {
            " (size limit reached)"
        } else {
            ""
        }
    ));
    // The server may ignore the size limit; never show more than asked for.
    for e in entries.into_iter().take(limit as usize) {
        let e = SearchEntry::construct(e);
        out.info(format!("dn: {}", clip(&e.dn)));
        let mut keys: Vec<_> = e.attrs.keys().collect();
        keys.sort();
        for k in keys {
            let vals = &e.attrs[k];
            for v in vals.iter().take(MAX_VALUES_PER_ATTR) {
                out.emit(Level::Detail, format!("{}: {}", clip(k), clip(v)));
            }
            if vals.len() > MAX_VALUES_PER_ATTR {
                out.emit(
                    Level::Detail,
                    format!(
                        "{}: ({} more values)",
                        clip(k),
                        vals.len() - MAX_VALUES_PER_ATTR
                    ),
                );
            }
        }
        for (k, vals) in &e.bin_attrs {
            out.emit(
                Level::Detail,
                format!("{}: <{} binary value(s)>", clip(k), vals.len()),
            );
        }
    }
    Ok(())
}

/// Cut long server-supplied text and drop control characters.
pub fn clip(s: &str) -> String {
    let clean: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if clean.chars().count() > MAX_VALUE_CHARS {
        let cut: String = clean.chars().take(MAX_VALUE_CHARS).collect();
        format!("{cut}... (cut)")
    } else {
        clean
    }
}

async fn tcp_connect(
    out: &mut Out<'_, '_>,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<std::net::TcpStream, LdapsError> {
    let addrs: Vec<SocketAddr> =
        match tokio::time::timeout(timeout, tokio::net::lookup_host((host, port))).await {
            Ok(Ok(a)) => a.collect(),
            Ok(Err(e)) => return Err(LdapsError::new(format!("cannot resolve {host}: {e}"))),
            Err(_) => return Err(LdapsError::new(format!("resolving {host} timed out"))),
        };
    if host.parse::<IpAddr>().is_err() {
        let list: Vec<String> = addrs.iter().map(|a| a.ip().to_string()).collect();
        out.ok(format!("{host} resolves to {}", list.join(", ")));
    }
    let mut last_err = None;
    for addr in addrs.iter().take(8) {
        let started = Instant::now();
        match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await {
            Ok(Ok(s)) => {
                out.ok(format!(
                    "connected to {addr} in {} ms",
                    started.elapsed().as_millis()
                ));
                return s.into_std().map_err(|e| LdapsError::new(e.to_string()));
            }
            Ok(Err(e)) => {
                out.warn(format!("{addr}: {e}"));
                last_err = Some(e.to_string());
            }
            Err(_) => {
                out.warn(format!("{addr}: timed out after {} s", timeout.as_secs()));
                last_err = Some("timed out".into());
            }
        }
    }
    Err(LdapsError::new(format!(
        "could not open a TCP connection to {host}:{port} ({}); check the address, port and firewalls",
        last_err.unwrap_or_else(|| "no addresses".into())
    )))
}

/// Host part of an LDAP URL; IPv6 needs brackets.
pub fn url_host(name: &str) -> String {
    match name.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
        _ => name.to_string(),
    }
}

fn report_chain(out: &mut Out<'_, '_>, seen: &Observed) {
    out.info(format!(
        "server presented {} certificate(s):",
        seen.chain.len()
    ));
    for (i, c) in seen.chain.iter().enumerate().take(10) {
        out.info(format!(
            "#{} {}",
            i + 1,
            if i == 0 {
                "(server)"
            } else {
                "(intermediate/CA)"
            }
        ));
        out.cert(c);
    }
    match &seen.outcome {
        Outcome::Verified => out.ok(format!(
            "certificate chain trusted and valid for \"{}\"",
            seen.server_name
        )),
        Outcome::Pinned { webpki_error } => {
            out.ok("server certificate exactly matches a loaded certificate (pinned)");
            out.warn(format!(
                "full chain validation would have failed: {webpki_error}"
            ));
        }
        Outcome::Insecure { would_fail } => {
            out.warn("certificate accepted only because verification is skipped");
            if let Some(e) = would_fail {
                out.warn(format!("normal validation would fail: {e}"));
            }
        }
        Outcome::Failed { .. } => {}
    }
}

fn explain_tls_failure(
    out: &mut Out<'_, '_>,
    err: &TlsError,
    chain: &[CertificateDer<'static>],
    name: &str,
) {
    let TlsError::InvalidCertificate(ce) = err else {
        return;
    };
    match ce {
        CertificateError::UnknownIssuer => {
            out.info("hint: the server's chain does not lead to any certificate you loaded.");
            out.info("      load the issuing (root) CA certificate, or the server's exact certificate to pin it.");
            if let Some(Ok((_, c))) = chain.last().map(|c| x509_parser::parse_x509_certificate(c)) {
                out.info(format!(
                    "      the top of the presented chain was issued by: {}",
                    c.issuer()
                ));
            }
        }
        CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
            out.info(format!(
                "hint: the certificate is not issued for \"{name}\"."
            ));
            if let Some(Ok((_, c))) = chain
                .first()
                .map(|c| x509_parser::parse_x509_certificate(c))
            {
                let sans = certs::subject_alt_names(&c);
                if !sans.is_empty() {
                    out.info(format!("      it is valid for: {}", sans.join(", ")));
                }
            }
            out.info(
                "      connect with one of those names, or keep the IP and set the TLS name to it.",
            );
        }
        CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
            out.info("hint: the server certificate (or one in its chain) has expired.");
        }
        CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
            out.info("hint: the certificate is not valid yet; check the clocks on this computer and the server.");
        }
        _ => {}
    }
}

/// LDAP result code name, plus the Active Directory reason hidden in the
/// "data XXX" part of the diagnostic message.
pub fn describe_ldap_result(rc: u32, text: &str) -> String {
    let name = match rc {
        1 => "operationsError",
        2 => "protocolError",
        7 => "authMethodNotSupported",
        8 => "strongerAuthRequired",
        13 => "confidentialityRequired",
        32 => "noSuchObject",
        34 => "invalidDNSyntax",
        48 => "inappropriateAuthentication",
        49 => "invalidCredentials",
        50 => "insufficientAccessRights",
        51 => "busy",
        52 => "unavailable",
        53 => "unwillingToPerform",
        _ => "",
    };
    let mut s = format!("rc={rc} {name}").trim_end().to_string();
    let text = clip(text.trim_end_matches('\0').trim());
    let text = text.trim();
    if !text.is_empty() {
        s.push_str(&format!(" \"{text}\""));
        if let Some(reason) = ad_reason(text) {
            s.push_str(&format!(" -> Active Directory: {reason}"));
        }
    }
    s
}

/// Decode the Active Directory "data XXX" sub-code.
pub fn ad_reason(text: &str) -> Option<&'static str> {
    let code = text.split("data ").nth(1)?.split(',').next()?.trim();
    Some(match code {
        "525" => "user not found",
        "52e" => "wrong password",
        "530" => "logon not permitted at this time",
        "531" => "logon not permitted from this workstation",
        "532" => "password expired",
        "533" => "account disabled",
        "701" => "account expired",
        "773" => "user must reset password",
        "775" => "account locked out",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn opts() -> TestOptions {
        TestOptions {
            host: "dc01.example.test".into(),
            port: None,
            starttls: false,
            certs: vec![],
            cert_format: None,
            p12_password: None,
            system_roots: false,
            tls_name: None,
            insecure: false,
            bind_dn: None,
            password: String::new(),
            allow_empty_password: false,
            whoami: true,
            search: None,
            timeout_secs: 5,
        }
    }

    #[test]
    fn ad_codes_are_decoded() {
        let t = "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 52e, v4563";
        assert_eq!(ad_reason(t), Some("wrong password"));
        let d = describe_ldap_result(49, &format!("{t}\0"));
        assert!(d.starts_with("rc=49 invalidCredentials \"80090308"));
        assert!(d.ends_with("-> Active Directory: wrong password"));
        assert_eq!(ad_reason("data 775, v4563"), Some("account locked out"));
        assert_eq!(ad_reason("no code here"), None);
        assert_eq!(describe_ldap_result(99, ""), "rc=99");
    }

    #[test]
    fn empty_password_needs_opt_in() {
        let mut o = opts();
        o.bind_dn = Some("svc@example.test".into());
        assert!(validate(&o).is_err());
        o.allow_empty_password = true;
        assert_eq!(
            validate(&o).unwrap(),
            Some(("svc@example.test".into(), String::new()))
        );
        o.bind_dn = Some("   ".into());
        assert_eq!(validate(&o).unwrap(), None);
    }

    #[test]
    fn bad_hosts_and_ports_are_refused() {
        let mut o = opts();
        o.host = " ".into();
        assert!(validate(&o).is_err());
        o.host = "ldaps://dc01".into();
        assert!(validate(&o).is_err());
        o.host = "dc01".into();
        o.port = Some(0);
        assert!(validate(&o).is_err());
        o.port = Some(3269);
        assert!(validate(&o).is_ok());
        o.certs = vec![PathBuf::from("a.pem"); MAX_CERT_FILES + 1];
        assert!(validate(&o).is_err());
    }

    #[test]
    fn ports_and_url_hosts() {
        assert_eq!(default_port(false), 636);
        assert_eq!(default_port(true), 389);
        assert_eq!(url_host("2001:db8::10"), "[2001:db8::10]");
        assert_eq!(url_host("192.0.2.10"), "192.0.2.10");
        assert_eq!(url_host("dc01.example.test"), "dc01.example.test");
    }

    #[test]
    fn clip_bounds_server_text() {
        assert_eq!(clip("a\nb\u{0}c"), "a b c");
        let long = "x".repeat(MAX_VALUE_CHARS + 10);
        let c = clip(&long);
        assert!(c.ends_with("... (cut)"));
        assert_eq!(c.chars().count(), MAX_VALUE_CHARS + "... (cut)".len());
    }

    #[test]
    fn certificate_files_load_and_detect() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/tools/tls_inspector/testdata");
        let (fmt, list) = certs::load(&dir.join("ca.pem"), None, None).unwrap();
        assert_eq!(fmt, CertFormat::Pem);
        assert_eq!(list.len(), 1);
        let lines = certs::describe(&list[0], now_secs());
        assert!(lines.iter().any(|l| l.starts_with("Subject : ")));
        assert!(lines.iter().any(|l| l.starts_with("SHA-256 : ")));
        // The same certificate as DER is detected without an extension hint.
        let der = list[0].as_ref().to_vec();
        assert_eq!(certs::detect(Path::new("ca.cer"), &der), CertFormat::Der);
        assert_eq!(certs::parse(&der, CertFormat::Der, None).unwrap().len(), 1);
        assert_eq!(certs::detect(Path::new("x.pfx"), b""), CertFormat::Pkcs12);
        assert!(certs::parse(b"junk", CertFormat::Pem, None).is_err());
        assert!(certs::parse(b"junk", CertFormat::Pkcs12, None).is_err());
        assert!(certs::load(&dir.join("missing.pem"), None, None).is_err());
    }

    /// Live check against a public LDAPS server: `cargo test ldaps_live -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore]
    async fn ldaps_live() {
        let mut o = opts();
        o.host = std::env::var("LDAPS_HOST").unwrap_or_else(|_| "ldap.jumpcloud.com".into());
        o.system_roots = true;
        let mut sink = |l: Level, t: String| println!("{l:?} {t}");
        println!("{:?}", run(&o, &mut sink).await);
    }

    #[tokio::test]
    async fn closed_port_fails_at_tcp_step() {
        // Bind then drop a listener to get a local port that refuses connections.
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let mut o = opts();
        o.host = "127.0.0.1".into();
        o.port = Some(port);
        o.timeout_secs = 2;
        let mut lines: Vec<(Level, String)> = Vec::new();
        let mut sink = |l: Level, t: String| lines.push((l, t));
        let err = run(&o, &mut sink).await.unwrap_err().to_string();
        assert!(err.contains("could not open a TCP connection"), "{err}");
        assert!(
            lines
                .iter()
                .any(|(l, t)| *l == Level::Step && t == "[2] TCP connection")
        );
    }

    #[tokio::test]
    async fn plain_listener_reports_no_certificate() {
        // A server that accepts and immediately closes: no TLS ever arrives.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                drop(s);
            }
        });
        let mut o = opts();
        o.host = "127.0.0.1".into();
        o.port = Some(port);
        o.insecure = true;
        o.timeout_secs = 2;
        let mut lines: Vec<(Level, String)> = Vec::new();
        let mut sink = |l: Level, t: String| lines.push((l, t));
        let err = run(&o, &mut sink).await.unwrap_err().to_string();
        assert!(err.contains("TLS/LDAP connection failed"), "{err}");
        assert!(
            lines
                .iter()
                .any(|(_, t)| t.contains("never presented a certificate"))
        );
    }
}
