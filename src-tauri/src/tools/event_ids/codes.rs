//! Coded values found inside Windows events: logon types, NTSTATUS failure
//! reasons (4625 Status and SubStatus, 4776 Status), Kerberos result codes
//! (4768, 4769, 4771) and ticket encryption types.

use serde::Serialize;

/// Which table a code came from.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum CodeKind {
    LogonType,
    NtStatus,
    Kerberos,
    Encryption,
}

impl CodeKind {
    /// Short label for the UI.
    pub fn label(self) -> &'static str {
        match self {
            CodeKind::LogonType => "Logon type",
            CodeKind::NtStatus => "NTSTATUS (Status, SubStatus)",
            CodeKind::Kerberos => "Kerberos result code",
            CodeKind::Encryption => "Ticket encryption type",
        }
    }
}

/// One decoded value.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Code {
    pub kind: CodeKind,
    pub kind_label: &'static str,
    pub code: &'static str,
    pub name: &'static str,
    pub meaning: &'static str,
}

type Row = (&'static str, &'static str, &'static str);

/// LogonType values in 4624, 4625 and 4634.
pub const LOGON_TYPES: &[Row] = &[
    (
        "2",
        "Interactive (console)",
        "Keyboard at the machine, or a KVM / VM console.",
    ),
    (
        "3",
        "Network (file shares, many services)",
        "SMB, RPC, WinRM, IIS with Windows auth. No credentials are cached on the target.",
    ),
    (
        "4",
        "Batch (scheduled task)",
        "A scheduled task running as a user.",
    ),
    (
        "5",
        "Service",
        "A service started under its configured account.",
    ),
    ("7", "Unlock", "A locked workstation was unlocked."),
    (
        "8",
        "NetworkCleartext (password sent in clear, e.g. IIS basic auth)",
        "The password reached the server in clear text, often IIS basic authentication.",
    ),
    (
        "9",
        "NewCredentials (runas /netonly)",
        "Local identity unchanged; new credentials used for outbound connections.",
    ),
    (
        "10",
        "RemoteInteractive (Remote Desktop)",
        "Remote Desktop or Remote Assistance.",
    ),
    (
        "11",
        "CachedInteractive (cached domain credentials)",
        "Logon with cached credentials while no domain controller was reachable.",
    ),
    (
        "12",
        "CachedRemoteInteractive",
        "Remote Desktop with cached credentials.",
    ),
    ("13", "CachedUnlock", "Unlock with cached credentials."),
];

/// NTSTATUS values seen in logon failures.
pub const NTSTATUS: &[Row] = &[
    ("0x00000000", "STATUS_SUCCESS", "Success."),
    (
        "0xc000005e",
        "STATUS_NO_LOGON_SERVERS",
        "no logon servers available to service the request",
    ),
    (
        "0xc0000064",
        "STATUS_NO_SUCH_USER",
        "user name does not exist",
    ),
    ("0xc000006a", "STATUS_WRONG_PASSWORD", "wrong password"),
    (
        "0xc000006c",
        "STATUS_PASSWORD_RESTRICTION",
        "password does not meet policy",
    ),
    (
        "0xc000006d",
        "STATUS_LOGON_FAILURE",
        "bad user name or authentication information",
    ),
    (
        "0xc000006e",
        "STATUS_ACCOUNT_RESTRICTION",
        "account restriction",
    ),
    (
        "0xc000006f",
        "STATUS_INVALID_LOGON_HOURS",
        "logon outside allowed hours",
    ),
    (
        "0xc0000070",
        "STATUS_INVALID_WORKSTATION",
        "logon from a workstation that is not allowed",
    ),
    ("0xc0000071", "STATUS_PASSWORD_EXPIRED", "password expired"),
    ("0xc0000072", "STATUS_ACCOUNT_DISABLED", "account disabled"),
    (
        "0xc00000dc",
        "STATUS_INVALID_SERVER_STATE",
        "the server was in the wrong state for the operation",
    ),
    (
        "0xc0000133",
        "STATUS_TIME_DIFFERENCE_AT_DC",
        "clock skew between client and domain controller",
    ),
    (
        "0xc000015b",
        "STATUS_LOGON_TYPE_NOT_GRANTED",
        "logon type not granted to this account",
    ),
    (
        "0xc000018c",
        "STATUS_TRUSTED_DOMAIN_FAILURE",
        "trust relationship between the domains failed",
    ),
    (
        "0xc0000192",
        "STATUS_NETLOGON_NOT_STARTED",
        "the Netlogon service is not running",
    ),
    ("0xc0000193", "STATUS_ACCOUNT_EXPIRED", "account expired"),
    (
        "0xc0000224",
        "STATUS_PASSWORD_MUST_CHANGE",
        "user must change password at next logon",
    ),
    (
        "0xc0000225",
        "STATUS_NOT_FOUND",
        "a Windows bug; not a risk on its own (Microsoft)",
    ),
    (
        "0xc0000234",
        "STATUS_ACCOUNT_LOCKED_OUT",
        "account locked out",
    ),
    (
        "0xc00002ee",
        "STATUS_UNFINISHED_CONTEXT_DELETED",
        "an error occurred during logon",
    ),
    (
        "0xc00002f9",
        "STATUS_PKINIT_NAME_MISMATCH",
        "smart card certificate does not map to the account",
    ),
    (
        "0xc0000371",
        "STATUS_NO_SECRETS",
        "the local account store does not have secret material for the account",
    ),
    (
        "0xc0000413",
        "STATUS_AUTHENTICATION_FIREWALL_FAILED",
        "authentication firewall blocked the logon",
    ),
];

/// Kerberos result codes in 4768 and 4769 Status, and 4771 FailureCode.
pub const KERBEROS: &[Row] = &[
    ("0x0", "KDC_ERR_NONE", "No error; the ticket was issued."),
    (
        "0x1",
        "KDC_ERR_NAME_EXP",
        "The client's entry in the database has expired.",
    ),
    (
        "0x3",
        "KDC_ERR_BAD_PVNO",
        "Requested protocol version is not supported.",
    ),
    (
        "0x6",
        "KDC_ERR_C_PRINCIPAL_UNKNOWN",
        "User name not found. Many of these from one source can be user name enumeration.",
    ),
    (
        "0x7",
        "KDC_ERR_S_PRINCIPAL_UNKNOWN",
        "Service name not found: no account has that SPN. Often a DNS alias or a missing SPN.",
    ),
    (
        "0x8",
        "KDC_ERR_PRINCIPAL_NOT_UNIQUE",
        "Duplicate SPN or user name; find it with setspn -X.",
    ),
    (
        "0xc",
        "KDC_ERR_POLICY",
        "Logon restrictions (workstation, hours or smart card required).",
    ),
    (
        "0xd",
        "KDC_ERR_BADOPTION",
        "The KDC cannot accommodate a requested option, often constrained delegation that is not allowed.",
    ),
    (
        "0xe",
        "KDC_ERR_ETYPE_NOTSUPP",
        "No encryption type in common between client, KDC and account (for example RC4 disabled, or an account with no AES keys).",
    ),
    (
        "0xf",
        "KDC_ERR_SUMTYPE_NOSUPP",
        "Checksum type not supported.",
    ),
    (
        "0x10",
        "KDC_ERR_PADATA_TYPE_NOSUPP",
        "Pre-authentication type not supported; with smart cards, usually a missing or bad KDC certificate.",
    ),
    (
        "0x12",
        "KDC_ERR_CLIENT_REVOKED",
        "Account disabled, expired or locked out.",
    ),
    ("0x17", "KDC_ERR_KEY_EXPIRED", "Password expired."),
    (
        "0x18",
        "KDC_ERR_PREAUTH_FAILED",
        "Wrong password. Many from one source are password guessing.",
    ),
    (
        "0x19",
        "KDC_ERR_PREAUTH_REQUIRED",
        "Pre-authentication required. Normal as the first step of most logons.",
    ),
    (
        "0x1b",
        "KDC_ERR_MUST_USE_USER2USER",
        "The server requires user-to-user authentication.",
    ),
    (
        "0x1f",
        "KRB_AP_ERR_BAD_INTEGRITY",
        "Integrity check on a decrypted field failed.",
    ),
    (
        "0x20",
        "KRB_AP_ERR_TKT_EXPIRED",
        "The ticket has expired; the client normally gets a new one.",
    ),
    (
        "0x21",
        "KRB_AP_ERR_TKT_NYV",
        "The ticket is not yet valid; check the clocks.",
    ),
    ("0x22", "KRB_AP_ERR_REPEAT", "A request was replayed."),
    (
        "0x25",
        "KRB_AP_ERR_SKEW",
        "Clock skew over 5 minutes between client and server.",
    ),
    (
        "0x26",
        "KRB_AP_ERR_BADADDR",
        "Network address in the ticket does not match.",
    ),
    (
        "0x29",
        "KRB_AP_ERR_MODIFIED",
        "The ticket could not be decrypted by the target: usually a duplicate SPN or a stale service account password.",
    ),
    (
        "0x2c",
        "KRB_AP_ERR_BADKEYVER",
        "The ticket's key version is not available on the server, often a password change not yet replicated.",
    ),
    ("0x3c", "KRB_ERR_GENERIC", "Generic error."),
    (
        "0x3e",
        "KDC_ERR_CLIENT_NOT_TRUSTED",
        "Smart card certificate not trusted, or revoked.",
    ),
    (
        "0x3f",
        "KDC_ERR_KDC_NOT_TRUSTED",
        "The client does not trust the KDC certificate.",
    ),
    (
        "0x40",
        "KDC_ERR_INVALID_SIG",
        "Smart card signature not valid.",
    ),
    (
        "0x41",
        "KDC_ERR_KEY_TOO_WEAK",
        "Key too weak (for example a short Diffie-Hellman key).",
    ),
    (
        "0x42",
        "KDC_ERR_CERTIFICATE_MISMATCH",
        "The smart card certificate does not match the account.",
    ),
];

/// TicketEncryptionType in 4768 and 4769.
pub const ENCRYPTION: &[Row] = &[
    (
        "0x1",
        "DES-CBC-CRC",
        "DES; disabled by default since Windows 7 and Server 2008 R2.",
    ),
    (
        "0x3",
        "DES-CBC-MD5",
        "DES; disabled by default since Windows 7 and Server 2008 R2.",
    ),
    ("0x11", "AES128", "AES128-CTS-HMAC-SHA1-96."),
    (
        "0x12",
        "AES256",
        "AES256-CTS-HMAC-SHA1-96; the normal value.",
    ),
    (
        "0x17",
        "RC4-HMAC (weak; common in Kerberoasting)",
        "RC4-HMAC. Service tickets with RC4 for accounts that support AES are a Kerberoasting signal.",
    ),
    ("0x18", "RC4-HMAC-EXP", "RC4 export grade; obsolete."),
    (
        "0xffffffff",
        "Failure",
        "No ticket issued; see the Status field.",
    ),
];

fn table(kind: CodeKind) -> &'static [Row] {
    match kind {
        CodeKind::LogonType => LOGON_TYPES,
        CodeKind::NtStatus => NTSTATUS,
        CodeKind::Kerberos => KERBEROS,
        CodeKind::Encryption => ENCRYPTION,
    }
}

/// Normalize a hex code: lower case, `0x` prefix, NTSTATUS padded to 8
/// digits, Kerberos codes without leading zeros.
fn norm(kind: CodeKind, raw: &str) -> Option<String> {
    let t = raw.trim().to_ascii_lowercase();
    if kind == CodeKind::LogonType {
        return t.parse::<u32>().ok().map(|n| n.to_string());
    }
    let digits = t.strip_prefix("0x").unwrap_or(&t);
    if digits.is_empty() || digits.len() > 8 || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let n = u32::from_str_radix(digits, 16).ok()?;
    Some(match kind {
        CodeKind::NtStatus => format!("0x{n:08x}"),
        _ => format!("0x{n:x}"),
    })
}

/// Look a value up in one table.
pub fn find(kind: CodeKind, raw: &str) -> Option<Code> {
    let key = norm(kind, raw)?;
    table(kind)
        .iter()
        .find(|r| r.0 == key)
        .map(|r| make(kind, r))
}

fn make(kind: CodeKind, r: &Row) -> Code {
    Code {
        kind,
        kind_label: kind.label(),
        code: r.0,
        name: r.1,
        meaning: r.2,
    }
}

/// Every table, for browsing.
pub fn all() -> Vec<Code> {
    [
        CodeKind::LogonType,
        CodeKind::NtStatus,
        CodeKind::Kerberos,
        CodeKind::Encryption,
    ]
    .into_iter()
    .flat_map(|k| table(k).iter().map(move |r| make(k, r)))
    .collect()
}

/// Logon type name (the text Event Log Analyzer shows).
pub fn logon_type(t: &str) -> Option<&'static str> {
    find(CodeKind::LogonType, t).map(|c| c.name)
}

/// Short NTSTATUS reason, or None for unknown codes and success.
pub fn ntstatus(code: &str) -> Option<&'static str> {
    find(CodeKind::NtStatus, code)
        .filter(|c| c.code != "0x00000000")
        .map(|c| c.meaning)
}

/// Kerberos result code name and meaning.
pub fn kerberos(code: &str) -> Option<&'static str> {
    find(CodeKind::Kerberos, code).map(|c| c.meaning)
}

/// Ticket encryption type name.
pub fn encryption(code: &str) -> Option<&'static str> {
    find(CodeKind::Encryption, code).map(|c| c.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookups_normalize() {
        assert_eq!(ntstatus("0xC000006A"), Some("wrong password"));
        assert_eq!(ntstatus("c000006a"), Some("wrong password"));
        assert_eq!(ntstatus("0x0"), None);
        assert_eq!(
            kerberos("0x18").map(|m| m.starts_with("Wrong password")),
            Some(true)
        );
        assert_eq!(kerberos("0x00000018"), kerberos("0x18"));
        assert_eq!(
            logon_type(" 10 "),
            Some("RemoteInteractive (Remote Desktop)")
        );
        assert!(encryption("0x17").unwrap().contains("RC4"));
        assert_eq!(find(CodeKind::NtStatus, "0xzz"), None);
        assert_eq!(find(CodeKind::NtStatus, "0x123456789"), None);
    }

    #[test]
    fn tables_are_normalized_and_unique() {
        for k in [
            CodeKind::LogonType,
            CodeKind::NtStatus,
            CodeKind::Kerberos,
            CodeKind::Encryption,
        ] {
            let rows = table(k);
            for r in rows {
                assert_eq!(norm(k, r.0).as_deref(), Some(r.0), "{k:?} {}", r.0);
            }
            let mut keys: Vec<_> = rows.iter().map(|r| r.0).collect();
            keys.sort_unstable();
            keys.dedup();
            assert_eq!(keys.len(), rows.len(), "{k:?} has duplicates");
        }
    }
}
