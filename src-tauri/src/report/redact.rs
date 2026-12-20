//! Report redaction: replace customer IPs, hostnames, usernames, email
//! addresses and detected secrets with consistent pseudonyms before a report
//! is written. The same original value always gets the same token within one
//! report (`[IP-1]`, `[HOST-2]`, `[USER-3]`, `[SECRET-1]`), so the report
//! still reads correctly. The mapping is returned for preview only; it is
//! never written into the exported report. Detection is heuristic and can
//! miss things; manual rules and exclusions cover the gaps.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use regex::{Captures, Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::core::{Block, Report};
use super::fake::{self, FakeKey};

/// Most manual rules accepted.
const MAX_RULES: usize = 200;
/// Most exclusions accepted.
const MAX_EXCLUSIONS: usize = 500;
/// Longest rule or exclusion text.
const MAX_RULE_LEN: usize = 500;
/// Compiled size cap for a user regex.
const RULE_REGEX_SIZE: usize = 1 << 20;
/// Most mapping entries returned for preview.
const MAX_PREVIEW: usize = 5000;
/// Largest text accepted by `redact_text`.
pub const MAX_TEXT: usize = 5 * 1024 * 1024;
/// Most mapping entries carried by one text session.
pub const MAX_SESSION: usize = 200_000;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RedactError {
    #[error("too many rules (limit {MAX_RULES})")]
    TooManyRules,
    #[error("too many exclusions (limit {MAX_EXCLUSIONS})")]
    TooManyExclusions,
    #[error("rule {0} is longer than {MAX_RULE_LEN} characters")]
    RuleTooLong(usize),
    #[error("rule {0} is empty")]
    EmptyRule(usize),
    #[error("rule {0} is not a valid regular expression: {1}")]
    BadRegex(usize, String),
    #[error("the text is larger than {} MB", MAX_TEXT / (1024 * 1024))]
    TextTooLarge,
    #[error("the session holds too many values (limit {MAX_SESSION}); start a new session")]
    SessionFull,
}

/// A manual find-and-replace rule.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct Rule {
    /// Text to find (case-insensitive), or a regular expression.
    pub find: String,
    /// Replacement; empty means a numbered token of `kind`.
    pub replace: String,
    pub regex: bool,
    /// What the match is, for its token (`[SECRET-n]`, a fake IP). None
    /// means `[CUSTOM-n]`. Ignored when `replace` is set.
    pub kind: Option<Kind>,
    /// Match case exactly (manual selections); otherwise case-insensitive.
    pub exact: bool,
}

/// What to redact.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct RedactOptions {
    pub ips: bool,
    pub hostnames: bool,
    pub emails: bool,
    pub usernames: bool,
    pub secrets: bool,
    pub rules: Vec<Rule>,
    /// MAC addresses.
    pub macs: bool,
    /// Device serial numbers (Fortinet formats and `serial: x` fields).
    pub serials: bool,
    /// Remove certificate blocks (they name the organization).
    pub certificates: bool,
    /// Payment card numbers (Luhn checked), US SSNs and phone numbers.
    pub pii: bool,
    /// Replace IPs and MACs with keyed fake addresses that keep subnets and
    /// vendor prefixes, instead of numbered tokens. Needs a session key.
    pub fake_addresses: bool,
    /// Values never replaced, case-insensitive. A domain also covers its
    /// subdomains (`example.com` keeps `mx.example.com`); an IPv4 entry may
    /// be a CIDR (`192.0.2.0/24`).
    pub exclusions: Vec<String>,
}

impl Default for RedactOptions {
    fn default() -> Self {
        Self {
            ips: true,
            hostnames: true,
            emails: true,
            usernames: true,
            secrets: true,
            rules: Vec::new(),
            macs: false,
            serials: false,
            certificates: false,
            pii: false,
            fake_addresses: false,
            exclusions: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
    Custom,
    Secret,
    Ip,
    Host,
    User,
    Mac,
    Serial,
    Pii,
}

impl Kind {
    fn prefix(self) -> &'static str {
        match self {
            Self::Custom => "CUSTOM",
            Self::Secret => "SECRET",
            Self::Ip => "IP",
            Self::Host => "HOST",
            Self::User => "USER",
            Self::Mac => "MAC",
            Self::Serial => "SERIAL",
            Self::Pii => "PII",
        }
    }
}

/// One original value and its replacement, for the preview.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MappingEntry {
    pub kind: Kind,
    pub original: String,
    pub token: String,
    pub count: usize,
}

/// Result of a redaction: the report to write plus what changed.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Redacted {
    pub report: Report,
    /// Shown in the preview only; never part of the report.
    pub mapping: Vec<MappingEntry>,
    pub mapping_truncated: bool,
    pub replacements: usize,
    pub emails: usize,
    pub private_keys: usize,
}

// ---------------------------------------------------------------- patterns

fn re(p: &str) -> Regex {
    // Patterns are constants, covered by tests.
    Regex::new(p).expect("valid built-in pattern")
}

/// Opens and closes a placeholder for a manual rule's replacement while the
/// built-in patterns run, so they never rewrite it. Private-use characters.
const HOLD_OPEN: char = '\u{E000}';
const HOLD_CLOSE: char = '\u{E001}';

static TOKEN: LazyLock<Regex> = LazyLock::new(|| re(r"^(?:\[[A-Z]+-\d+\]|\x{E000}\d+\x{E001})$"));

/// Text that already holds a replacement somewhere inside.
static HAS_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    re(r"\[[A-Z]+-\d+\]|\[(?:PRIVATE KEY|CERTIFICATE) REMOVED\]|\x{E000}\d+\x{E001}")
});

static HELD: LazyLock<Regex> = LazyLock::new(|| re(r"\x{E000}(\d+)\x{E001}"));

static PRIVATE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----",
    )
});

/// `password: x`, `DB_PASSWORD=x`, `"client_secret": "x"`, `X-API-Key: x`,
/// `--password=x`: an identifier holding a secret word, a separator, a value.
/// The name is checked component by component afterwards (`secret_name`), so
/// `keyboard_layout` and `password_policy` are left alone. Group 1 is the
/// character before the name, group 3 the separator (with a closing quote).
static SECRET_KV: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?i)(^|[^a-z0-9_.])((?:[a-z0-9][a-z0-9_.-]*?)?(?:pass|pwd|secret|token|key|auth|credential|psk|community|webhook|sess)[a-z0-9_.-]*)(["']?[ \t]*(?:=>|[:=])[ \t]*)("[^"\r\n]*"|'[^'\r\n]*'|[^\s"',;&}]+)"#,
    )
});

/// `scheme://user:password@host`: group 2 is the user, group 3 the password.
static URL_CREDS: LazyLock<Regex> =
    LazyLock::new(|| re(r#"(?i)\b([a-z][a-z0-9+.-]{1,20}://)([^\s:/?#@"'<>]*):([^\s/?#"'<>]+)@"#));

/// `--password value`, `--api-token value`: long options with a space.
static CLI_LONG: LazyLock<Regex> = LazyLock::new(|| {
    re(r#"(?i)(^|[ \t])--([a-z0-9][a-z0-9-]*)([ \t]+)("[^"\r\n]*"|'[^'\r\n]*'|[^\s"'-][^\s"']*)"#)
});

/// MySQL and MariaDB clients: `-pPASSWORD` attached to the flag.
static CLI_MYSQL_P: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?m)(\b(?i:mysql[a-z]*|mariadb[a-z-]*)\b[^\r\n]*?[ \t]-p)("[^"\r\n]*"|'[^'\r\n]*'|[^\s"']+)"#,
    )
});

/// `sshpass -p x`, `docker login -p x` (and podman, nerdctl, buildah).
static CLI_SPACED_P: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?m)(\b(?:sshpass|(?:docker|podman|nerdctl|buildah)[ \t]+login)\b[^\r\n]*?[ \t]-p[ \t]*)("[^"\r\n]*"|'[^'\r\n]*'|[^\s"']+)"#,
    )
});

/// The account in `docker login -u x` and `mysql -u x` / `mysql -ux`.
static CLI_USER: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?m)(\b(?:(?:docker|podman|nerdctl|buildah)[ \t]+login|(?i:mysql[a-z]*|mariadb[a-z-]*))\b[^\r\n]*?[ \t](?:-u|--username|--user)(?:[ \t]+|=)?)("[^"\r\n]*"|'[^'\r\n]*'|[^\s"'-][^\s"']*)"#,
    )
});

/// `curl -u user:password`, `--user user:password`.
static CLI_USERPASS: LazyLock<Regex> =
    LazyLock::new(|| re(r#"(^|[ \t])(-u|--user)([ \t]+|=)(["']?)([^\s:"']+):([^\s"']+)"#));

/// Webhook URLs whose path is the credential (Slack, Discord).
static WEBHOOK_PATH: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)((?:hooks\.slack\.com/(?:services|workflows|triggers)|discord(?:app)?\.com/api/webhooks)/)([A-Za-z0-9_/-]+)",
    )
});

/// Device config lines: FortiOS `set password ENC x`, Cisco `enable secret 5 x`,
/// `username u privilege 15 secret 9 x`, `snmp-server community x RO`,
/// `key-string 7 x`, `tacacs-server key x`, PAN-OS and Junos `set ... secret x`.
/// Group 4 is an encryption type or format word kept before the value.
static SECRET_CONFIG: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r"(?im)(",
        // FortiOS: the keyword right after `set`.
        r"\bset[ \t]+(?:password|passwd|psksecret|secret|key|api-key|apikey|token|client-secret|oauth-secret|secret-key|access-key|auth-pwd|priv-pwd|passphrase|pre-shared-key|private-key|password2|ppk-secret|auth-password|sso-password|secondary-secret|tertiary-secret|community|ldap-password|md5-key)",
        // PAN-OS and Junos: the keyword later in a `set` line.
        r"|^[ \t]*set[ \t]+[^\r\n]*?[ \t](?:secret|phash|password|passwd|pre-shared-key|encrypted-password|authentication-key|bind-password|community-string|authpwd|privpwd|auth-password|priv-password|passphrase|psk)",
        // Cisco IOS, ASA, NX-OS.
        r"|\benable[ \t]+(?:secret|password)(?:[ \t]+level[ \t]+\d+)?",
        r"|\busername[ \t]+\S+(?:[ \t]+(?:privilege[ \t]+\d+|algorithm-type[ \t]+\S+|view[ \t]+\S+|role[ \t]+\S+))*[ \t]+(?:password|secret)",
        r"|^[ \t]*password",
        r"|^[ \t]*key[ \t]+[0-9]",
        r"|\bkey-string",
        r"|\bsnmp-server[ \t]+community",
        r"|\bsnmp[ \t]+community",
        r"|\bpre-shared-key(?:[ \t]+(?:local|remote))?(?:[ \t]+(?:address|hostname)[ \t]+\S+(?:[ \t]+\d{1,3}(?:\.\d{1,3}){3})?[ \t]+key)?",
        r"|\bcrypto[ \t]+isakmp[ \t]+key",
        r"|\b(?:tacacs|radius)-server[ \t]+(?:host[ \t]+\S+(?:[ \t]+(?:auth-port|acct-port|port|timeout|single-connection)(?:[ \t]+\d+)?)*[ \t]+)?key",
        r"|\b(?:message-digest-key|authentication-key)[ \t]+\d+[ \t]+md5",
        r"|\bip[ \t]+ospf[ \t]+authentication-key",
        r"|\bsnmp-server[ \t]+user[ \t]+\S+[ \t]+\S+[ \t]+v3(?:[ \t]+encrypted)?[ \t]+auth[ \t]+\S+",
        r"|[ \t]priv[ \t]+(?:des|3des|aes(?:[ \t]+\d+)?)",
        r")([ \t]+)((?:ENC[ \t]+|[0-9][ \t]+|ascii-text[ \t]+|hexadecimal[ \t]+|key[ \t]+)?)",
        r#"("[^"\r\n]*"|[^\s<>=:][^\s<>]*)"#,
    ))
});

/// PAN-OS and other XML configs: `<phash>x</phash>`, `<key>x</key>`.
static SECRET_XML: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)<(phash|key|password|passwd|secret|shared-secret|private-key|pre-shared-key|community|community-string|authpwd|privpwd|auth-password|priv-password|bind-password|passphrase|psk|api-key|token)>([^<\r\n]+)</([a-z-]+)>",
    )
});

/// Unix crypt, Cisco type 5/8/9 and Junos `$9$` hashes.
static SECRET_HASH: LazyLock<Regex> =
    LazyLock::new(|| re(r"\$(?:1|2[abxy]?|5|6|7|8|9|y|sha1|md5)\$[A-Za-z0-9./$=+_-]{4,}"));

/// Recognizable credential formats that stand on their own: AWS, JWT,
/// GitHub, Slack, OpenAI and Anthropic, GitLab, Stripe, Google, SendGrid,
/// HashiCorp Vault and npm. No trailing `\b`, so a value that ends in `-`
/// or `_` is taken whole. Groups 1 and 2 are a `Bearer` or `Basic` value.
static SECRET_STANDALONE: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r"\b(?:(?:AKIA|ASIA)[0-9A-Z]{16,}",
        r"|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
        r"|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}",
        r"|xox[abprse]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,}",
        r"|sk-[A-Za-z0-9_-]{20,}",
        r"|gl(?:pat|dt|rt|ptt|cbt|ft|imt|soat|oas)-[A-Za-z0-9_-]{20,}",
        r"|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}|whsec_[A-Za-z0-9]{20,}",
        r"|AIza[0-9A-Za-z_-]{30,}",
        r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}",
        r"|hv[sbr]\.[A-Za-z0-9_-]{20,}",
        r"|npm_[A-Za-z0-9]{30,})",
        r"|\b((?i:Bearer|Basic)[ \t]+)([A-Za-z0-9._~+/=-]{12,})",
    ))
});

/// Payment card numbers: 4-4-4-4(-3), Amex 4-6-5, or 13 to 19 digits in a
/// row. Checked afterwards for a card prefix and the Luhn digit.
static CARD: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"\b(?:\d{4}([ -])\d{4}[ -]\d{4}[ -]\d{4}(?:[ -]\d{3})?|\d{4}[ -]\d{6}[ -]\d{5}|\d{13,19})\b",
    )
});

/// US social security numbers.
static SSN: LazyLock<Regex> = LazyLock::new(|| re(r"\b\d{3}-\d{2}-\d{4}\b"));

/// Phone numbers: `+44 20 7946 0958`, `+1-555-010-0235`, `+12025550123`,
/// `(555) 010-0235`, `555-010-0235`, `555.010.0235`.
static PHONE: LazyLock<Regex> = LazyLock::new(|| {
    re(r"\+\d{1,3}(?:[ .-]?\(?\d{1,4}\)?){1,5}|(?:\(\d{3}\)[ .-]?|\b\d{3}[.-])\d{3}[.-]\d{4}\b")
});

static CERTIFICATE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"-----BEGIN [A-Z0-9 ]*CERTIFICATE(?: REQUEST)?-----[\s\S]*?-----END [A-Z0-9 ]*CERTIFICATE(?: REQUEST)?-----",
    )
});

/// FortiOS shows every stored secret as `set <name> ENC <value>`.
static FORTI_ENC: LazyLock<Regex> =
    LazyLock::new(|| re(r#"(?m)(\bset\s+[a-z0-9-]+\s+ENC\s+)("[^"\r\n]*"|\S+)"#));

/// `set hostname "x"`, `hostname x`, `sysname x`, `Hostname: x`.
static HOST_CMD: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?im)^([ \t]*(?:(?:set[ \t]+(?:system[ \t]+|deviceconfig[ \t]+system[ \t]+)?)?host-?name|sysname|switchname)(?:[ \t]*[:=][ \t]*|[ \t]+))("[^"\r\n]+"|[^\s";]+)"#,
    )
});

/// `host=LAPTOP-1`, `hostname: x`, FortiOS log `devname="x"`.
static HOST_KV: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?i)(^|[^a-z0-9_.-])((?:host|hostname|host-name|host_name|devname|device-name|device_name|computername|computer_name|client-hostname|client_hostname)[ \t]*[:=][ \t]*)("[^"\r\n]+"|[^\s",;&<>]+)"#,
    )
});

/// Config lines that name an account: `set username x`, LDAP bind users.
static SET_USER: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?im)^([ \t]*set[ \t]+(?:username|admin-username|ldap-username|bind-user|sso-username|system[ \t]+login[ \t]+user|mgt-config[ \t]+users)[ \t]+)("[^"\r\n]*"|\S+)"#,
    )
});

/// Cisco `username jdoe privilege 15 secret ...`: group 2 is the account.
static CISCO_USER: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?im)^([ \t]*username[ \t]+)("[^"\r\n]*"|\S+)([ \t]+(?:privilege|password|secret|algorithm-type|view|role|nopassword|attributes|encrypted|autocommand)\b)"#,
    )
});

/// MAC addresses: `00:11:22:33:44:55`, `00-11-22-33-44-55`, `0011.2233.4455`.
pub(crate) static MAC: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)\b(?:[0-9a-f]{2}(?::[0-9a-f]{2}){5}|[0-9a-f]{2}(?:-[0-9a-f]{2}){5}|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})\b",
    )
});

/// Fortinet serial numbers (`FGT60F...`, `FGVM...`, `FAP...`, FortiSwitch `S124...`).
static SERIAL: LazyLock<Regex> = LazyLock::new(|| {
    re(r"\b(?:F[A-Z][A-Z0-9]{6,14}[0-9]{6}|S[0-9]{3}[A-Z][A-Z0-9]{3,10}[0-9]{6})\b")
});

/// `Serial-Number: x`, `serial=x`, `S/N: x`.
static SERIAL_KV: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?i)\b(serial(?:[ _-]?(?:number|no|num))?|s/n)(\s*[:=]\s*)("[^"\r\n]*"|[A-Za-z0-9][A-Za-z0-9-]{4,63})"#,
    )
});

static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)\b([a-z0-9][a-z0-9._%+-]{0,63})@([a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?)+)\b",
    )
});

/// A run of digits and dots; checked afterwards for exactly four octets, so
/// OIDs (1.3.6.1.2.1) and versions (1.2.3) are left alone.
pub(crate) static V4_RUN: LazyLock<Regex> = LazyLock::new(|| re(r"[0-9][0-9.]*[0-9]"));

/// Candidate IPv6 text; parsed afterwards. MACs and times do not parse.
pub(crate) static V6_RUN: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)[0-9a-f:]*:[0-9a-f:]*[0-9a-f.]*"));

static HOSTNAME: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)\b[a-z0-9_](?:[a-z0-9_-]{0,62}[a-z0-9])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,62}[a-z0-9])?)+\.?\b",
    )
});

/// `user=alice`, `TargetUserName: alice`, `account name: alice`.
static USER_KV: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?i)\b(user(?:\s?name)?|account(?:\s?name)?|login(?:\s?name)?|logon\s?name|targetusername|subjectusername|samaccountname|user\s?id|uid)(\s*[:=]\s*)("[^"\r\n]*"|[^\s,;"]+)"#,
    )
});

/// `DOMAIN\user`, only after a start, space, quote or bracket so paths like
/// `C:\Windows\System32` are not taken.
static USER_DOMAIN: LazyLock<Regex> = LazyLock::new(|| {
    re(r#"(^|[\s"'(\[,=])([A-Za-z][A-Za-z0-9.-]{0,63})\\([A-Za-z0-9._$-]{1,64})"#)
});

static KEY_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)^(password|passwd|passphrase|secret|psk|pre-?shared ?key|community|community string|api ?key|token|auth(entication)? (key|password)|priv(acy)? (key|password)|private key)$",
    )
});
static KEY_USER: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)^(user|username|user ?name|account|account ?name|login|logon ?name|targetusername|subjectusername|samaccountname|user ?id|uid|security name)$",
    )
});
static KEY_HOST: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)^(host|hostname|host ?name|computer|computer ?name|device|device ?name|sysname|system name|workstation|workstation ?name|server|server ?name)$",
    )
});

/// Common generic and internal top-level labels. Any other two-letter label
/// is taken as a country code unless it is a common file extension.
const TLDS: &[&str] = &[
    "com",
    "net",
    "org",
    "edu",
    "gov",
    "mil",
    "int",
    "info",
    "biz",
    "name",
    "pro",
    "aero",
    "coop",
    "museum",
    "mobi",
    "app",
    "dev",
    "cloud",
    "online",
    "site",
    "tech",
    "xyz",
    "store",
    "shop",
    "blog",
    "io",
    "ai",
    "email",
    "group",
    "solutions",
    "services",
    "systems",
    "network",
    "security",
    "digital",
    "global",
    "world",
    "company",
    "agency",
    "health",
    "bank",
    "insurance",
    "law",
    "media",
    "news",
    "live",
    "zone",
    "link",
    "page",
    "top",
    "club",
    "work",
    "one",
    "host",
    "website",
    "space",
    "today",
    "center",
    "support",
    "consulting",
    "microsoft",
    "google",
    "amazon",
    "local",
    "lan",
    "corp",
    "internal",
    "intranet",
    "home",
    "localdomain",
    "domain",
    "office",
    "priv",
    "private",
    "example",
    "test",
    "invalid",
    "localhost",
    "arpa",
    "onion",
];

/// Two-letter labels that are far more often file extensions than ccTLDs.
const FILE_EXT_2: &[&str] = &[
    "py", "rs", "ts", "js", "md", "sh", "pl", "rb", "cs", "ps", "db", "gz", "xz", "7z", "go", "hh",
    "cc",
];

/// Account names that identify no one.
const BUILTIN_USERS: &[&str] = &[
    "-",
    "system",
    "local service",
    "network service",
    "anonymous logon",
    "n/a",
    "none",
    "null",
    "nt authority",
    "localsystem",
    "admin",
    "root",
];

/// `login=failed` is an outcome, not an account.
const LOGIN_RESULTS: &[&str] = &["success", "successful", "failed", "failure", "ok", "denied"];

/// FortiOS sections whose `edit` names are accounts.
const USER_SECTIONS: &[&str] = &["system admin", "user local", "system snmp user"];

fn looks_like_host(s: &str) -> bool {
    let s = s.trim_end_matches('.');
    if MAC.is_match(s) && MAC.find(s).is_some_and(|m| m.len() == s.len()) {
        return false;
    }
    let Some(tld) = s.rsplit('.').next() else {
        return false;
    };
    if !s.contains('.') || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    let tld = tld.to_ascii_lowercase();
    if tld.len() == 2 {
        return !FILE_EXT_2.contains(&tld.as_str());
    }
    TLDS.contains(&tld.as_str())
}

/// How sure a field name is that its value is a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Strength {
    /// `key`, `auth`, `pass`, `session`: numbers and short words are skipped.
    Weak,
    /// `password`, `secret`, `token`, `api_key`: any real value is redacted.
    Strong,
}

/// Name components that always mean a secret.
const SECRET_STRONG: &[&str] = &[
    "password",
    "passwords",
    "passwd",
    "pwd",
    "passphrase",
    "secret",
    "secrets",
    "psk",
    "psksecret",
    "token",
    "tokens",
    "apikey",
    "credential",
    "credentials",
    "community",
    "webhook",
    "privatekey",
    "accesskey",
    "secretkey",
    "masterkey",
    "signingkey",
    "encryptionkey",
];
/// Components that hold a secret when they end a longer word
/// (`bindpassword`, `clientsecret`, `jsessionid`).
const SECRET_SUFFIX: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "credentials",
    "sessionid",
    "sessid",
];
/// Components that usually mean a secret.
const SECRET_WEAK: &[&str] = &["key", "keys", "auth", "pass", "session"];
/// Words before `key` that make it a credential (`api_key`, `ACCESS_KEY`).
const KEY_QUALIFIERS: &[&str] = &[
    "api",
    "access",
    "secret",
    "private",
    "master",
    "signing",
    "encryption",
    "client",
    "license",
    "auth",
    "shared",
    "preshared",
    "ssh",
    "app",
    "consumer",
    "publishable",
    "subscription",
    "account",
    "storage",
    "service",
    "stripe",
    "admin",
];
/// A last component that says the value describes a secret rather than
/// being one: `password_policy`, `primary_key_column`, `token_url`.
const NOT_SECRET_LAST: &[&str] = &[
    "policy",
    "policies",
    "column",
    "col",
    "layout",
    "length",
    "len",
    "size",
    "id",
    "ids",
    "name",
    "names",
    "type",
    "types",
    "method",
    "mode",
    "file",
    "filename",
    "path",
    "dir",
    "url",
    "uri",
    "endpoint",
    "expiry",
    "expires",
    "expiration",
    "expire",
    "age",
    "timeout",
    "ttl",
    "count",
    "enabled",
    "enable",
    "required",
    "field",
    "prompt",
    "hint",
    "format",
    "algorithm",
    "alg",
    "algo",
    "bits",
    "version",
    "label",
    "header",
    "location",
    "server",
    "host",
    "port",
    "provider",
    "scheme",
    "realm",
    "protocol",
    "level",
    "scope",
    "class",
    "index",
    "idx",
    "usage",
    "store",
    "stdin",
    "env",
    "var",
    "min",
    "max",
    "complexity",
    "strength",
    "history",
    "lockout",
    "reset",
    "rotation",
    "interval",
    "days",
    "retries",
    "attempts",
    "status",
    "state",
    "result",
    "user",
    "username",
    "fingerprint",
];
/// Values that are settings, not secrets.
const NOT_SECRET_VALUES: &[&str] = &[
    "true",
    "false",
    "yes",
    "no",
    "null",
    "none",
    "nil",
    "on",
    "off",
    "enabled",
    "disabled",
    "enable",
    "disable",
    "required",
    "optional",
    "undefined",
    "n/a",
    "-",
];
/// More words that follow `auth:` or `key:` without being secrets.
const NOT_SECRET_WEAK_VALUES: &[&str] = &[
    "success", "failed", "failure", "ok", "basic", "digest", "bearer", "ntlm", "kerberos", "plain",
    "login", "md5", "sha", "sha1", "sha256", "sha512", "aes", "des", "local", "radius", "ldap",
    "tacacs", "saml", "oauth", "oidc", "pap", "chap", "mschap", "mschapv2", "any", "all",
];

/// Split a field name into lowercase components on `_`, `-`, `.` and
/// camelCase boundaries.
fn name_parts(name: &str) -> Vec<String> {
    let mut parts = Vec::new();
    for word in name.split(['_', '-', '.']) {
        let mut cur = String::new();
        let mut prev_lower = false;
        for ch in word.chars() {
            if ch.is_ascii_uppercase() && prev_lower && !cur.is_empty() {
                parts.push(std::mem::take(&mut cur));
            }
            prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
            cur.push(ch.to_ascii_lowercase());
        }
        if !cur.is_empty() {
            parts.push(cur);
        }
    }
    parts
}

/// Whether a field name holds a secret, and how sure that is.
fn secret_name(name: &str) -> Option<Strength> {
    let parts = name_parts(name);
    let last = parts.last()?;
    if parts.first().is_some_and(|p| p == "no") {
        return None;
    }
    let session = parts.iter().any(|p| p.starts_with("sess"));
    if NOT_SECRET_LAST.contains(&last.as_str()) && !(session && last == "id") {
        return None;
    }
    let mut found = None;
    for (i, p) in parts.iter().enumerate() {
        let p = p.as_str();
        if SECRET_STRONG.contains(&p) || SECRET_SUFFIX.iter().any(|s| p.ends_with(s)) {
            return Some(Strength::Strong);
        }
        if (p == "key" || p == "keys") && i > 0 && KEY_QUALIFIERS.contains(&parts[i - 1].as_str()) {
            return Some(Strength::Strong);
        }
        if SECRET_WEAK.contains(&p) || (p == "id" && session) {
            found = Some(Strength::Weak);
        }
    }
    found
}

/// Whether `v` (quotes removed) is worth redacting under a name of `strength`.
fn secret_value(v: &str, strength: Strength) -> bool {
    let v = v.trim();
    if v.is_empty()
        || HAS_TOKEN.is_match(v)
        || v.chars().all(|c| c == '*')
        || (v.len() >= 3 && v.chars().all(|c| c == 'x' || c == 'X'))
        || v.starts_with("${")
        || v.starts_with("{{")
    {
        return false;
    }
    let lower = v.to_ascii_lowercase();
    if NOT_SECRET_VALUES.contains(&lower.as_str()) {
        return false;
    }
    if strength == Strength::Weak
        && (v.chars().count() <= 3
            || (v.len() < 8 && v.bytes().all(|b| b.is_ascii_digit()))
            || NOT_SECRET_WEAK_VALUES.contains(&lower.as_str()))
    {
        return false;
    }
    true
}

/// Luhn check digit over ASCII digits.
fn luhn(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    for (i, d) in digits.iter().rev().enumerate() {
        let mut n = u32::from(d - b'0');
        if i % 2 == 1 {
            n *= 2;
            if n > 9 {
                n -= 9;
            }
        }
        sum += n;
    }
    sum.is_multiple_of(10)
}

/// A card number: a known issuer prefix, 13 to 19 digits, valid Luhn digit.
fn is_card(s: &str) -> bool {
    let d: Vec<u8> = s.bytes().filter(u8::is_ascii_digit).collect();
    if !(13..=19).contains(&d.len()) {
        return false;
    }
    let p2 = (d[0] - b'0') * 10 + (d[1] - b'0');
    let p3 = u16::from(p2) * 10 + u16::from(d[2] - b'0');
    let p4 = p3 * 10 + u16::from(d[3] - b'0');
    let issuer = d[0] == b'4'
        || (51..=55).contains(&p2)
        || (22..=27).contains(&p2)
        || ((p2 == 34 || p2 == 37) && d.len() == 15)
        || p4 == 6011
        || p2 == 65
        || (644..=649).contains(&p3)
        || p2 == 35
        || (300..=305).contains(&p3)
        || p2 == 36
        || p2 == 38;
    issuer && luhn(&d)
}

/// The match at `start..end` stands alone: not part of an address, a
/// version, a date or a longer number.
fn stands_alone(hay: &str, start: usize, end: usize) -> bool {
    let before = hay[..start].chars().next_back();
    if before.is_some_and(|c| c.is_alphanumeric() || "._:/-+\\".contains(c)) {
        return false;
    }
    let mut after = hay[end..].chars();
    match after.next() {
        Some(c) if c.is_alphanumeric() || c == '_' => false,
        Some('.' | '-' | ':' | '/') => !after.next().is_some_and(|c| c.is_ascii_alphanumeric()),
        _ => true,
    }
}

/// A phone number match: 8 to 15 digits, and an international number
/// written without separators has at least 10.
fn is_phone(m: &str) -> bool {
    let digits = m.bytes().filter(u8::is_ascii_digit).count();
    if !(8..=15).contains(&digits) {
        return false;
    }
    if let Some(rest) = m.strip_prefix('+') {
        let seps = rest.bytes().filter(|b| !b.is_ascii_digit()).count();
        return if seps == 0 { digits >= 10 } else { seps >= 2 };
    }
    true
}

fn is_mask(ip: Ipv4Addr) -> bool {
    let n = u32::from(ip);
    n != 0 && n.leading_ones() + n.trailing_zeros() == 32
}

fn keep_v4(ip: Ipv4Addr) -> bool {
    ip.is_unspecified() || ip.is_loopback() || ip.is_broadcast() || is_mask(ip)
}

fn keep_v6(ip: Ipv6Addr) -> bool {
    ip.is_unspecified() || ip.is_loopback()
}

// ---------------------------------------------------------------- engine

enum Exclusion {
    Text(String),
    V4Net(u32, u32),
}

fn parse_exclusion(s: &str) -> Option<Exclusion> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Some((addr, len)) = s.split_once('/')
        && let (Ok(a), Ok(l)) = (addr.parse::<Ipv4Addr>(), len.parse::<u32>())
        && l <= 32
    {
        let mask = if l == 0 { 0 } else { u32::MAX << (32 - l) };
        return Some(Exclusion::V4Net(u32::from(a) & mask, mask));
    }
    Some(Exclusion::Text(s.trim_end_matches('.').to_lowercase()))
}

struct CompiledRule {
    re: Regex,
    replace: String,
    kind: Kind,
}

struct Redactor<'a> {
    opts: &'a RedactOptions,
    rules: Vec<CompiledRule>,
    exclusions: Vec<Exclusion>,
    map: HashMap<(Kind, String), usize>,
    entries: Vec<MappingEntry>,
    counters: HashMap<Kind, usize>,
    replacements: usize,
    emails: usize,
    private_keys: usize,
    certificates: usize,
    /// Set for fake addresses.
    key: Option<FakeKey>,
    /// Manual rule replacements held out of the built-in patterns.
    held: Vec<String>,
}

/// The lookup key for an original value.
fn norm(kind: Kind, original: &str) -> String {
    match kind {
        Kind::Secret | Kind::Custom => original.to_string(),
        Kind::Mac => original
            .chars()
            .filter(char::is_ascii_hexdigit)
            .collect::<String>()
            .to_ascii_lowercase(),
        _ => original.trim_end_matches('.').to_lowercase(),
    }
}

fn fake_ip(key: &FakeKey, s: &str) -> Option<String> {
    if let Ok(v4) = s.parse::<Ipv4Addr>() {
        return Some(fake::fake_v4(key, v4).to_string());
    }
    s.parse::<Ipv6Addr>()
        .ok()
        .map(|v6| fake::fake_v6(key, v6).to_string())
}

/// Split a FortiOS value list (`"a" "b c" d`) keeping each item's quotes.
fn forti_items(rest: &str) -> Vec<(bool, &str)> {
    let mut out = Vec::new();
    let mut s = rest.trim();
    while !s.is_empty() {
        if let Some(r) = s.strip_prefix('"') {
            let end = r.find('"').unwrap_or(r.len());
            out.push((true, &r[..end]));
            s = r.get(end + 1..).unwrap_or("").trim_start();
        } else {
            let end = s.find(char::is_whitespace).unwrap_or(s.len());
            out.push((false, &s[..end]));
            s = s[end..].trim_start();
        }
    }
    out
}

impl<'a> Redactor<'a> {
    fn new(opts: &'a RedactOptions) -> Result<Self, RedactError> {
        if opts.rules.len() > MAX_RULES {
            return Err(RedactError::TooManyRules);
        }
        if opts.exclusions.len() > MAX_EXCLUSIONS {
            return Err(RedactError::TooManyExclusions);
        }
        let mut rules = Vec::new();
        for (i, r) in opts.rules.iter().enumerate() {
            let n = i + 1;
            if r.find.chars().count() > MAX_RULE_LEN || r.replace.chars().count() > MAX_RULE_LEN {
                return Err(RedactError::RuleTooLong(n));
            }
            if r.find.trim().is_empty() {
                return Err(RedactError::EmptyRule(n));
            }
            let pattern = if r.regex {
                r.find.clone()
            } else {
                regex::escape(r.find.trim())
            };
            let re = RegexBuilder::new(&pattern)
                .case_insensitive(!r.exact)
                .size_limit(RULE_REGEX_SIZE)
                .build()
                .map_err(|e| RedactError::BadRegex(n, e.to_string()))?;
            if re.is_match("") {
                return Err(RedactError::EmptyRule(n));
            }
            rules.push(CompiledRule {
                re,
                replace: r.replace.trim().to_string(),
                kind: r.kind.unwrap_or(Kind::Custom),
            });
        }
        let exclusions = opts
            .exclusions
            .iter()
            .filter(|e| e.chars().count() <= MAX_RULE_LEN)
            .filter_map(|e| parse_exclusion(e))
            .collect();
        Ok(Self {
            opts,
            rules,
            exclusions,
            map: HashMap::new(),
            entries: Vec::new(),
            counters: HashMap::new(),
            replacements: 0,
            emails: 0,
            private_keys: 0,
            certificates: 0,
            key: None,
            held: Vec::new(),
        })
    }

    /// Continue a text session: earlier values keep their replacements.
    fn seed(&mut self, entries: &[MappingEntry]) {
        for e in entries {
            let key = if e.kind == Kind::Custom && !TOKEN.is_match(&e.token) {
                format!("{}\u{0}{}", e.original, e.token)
            } else {
                norm(e.kind, &e.original)
            };
            if self.map.contains_key(&(e.kind, key.clone())) {
                continue;
            }
            if let Some(n) = e
                .token
                .strip_prefix(&format!("[{}-", e.kind.prefix()))
                .and_then(|t| t.strip_suffix(']'))
                .and_then(|t| t.parse::<usize>().ok())
            {
                let c = self.counters.entry(e.kind).or_insert(0);
                *c = (*c).max(n);
            }
            self.map.insert((e.kind, key), self.entries.len());
            self.entries.push(MappingEntry {
                count: 0,
                ..e.clone()
            });
        }
    }

    fn excluded(&self, kind: Kind, value: &str) -> bool {
        if kind == Kind::Custom {
            return false;
        }
        let v = value.trim_end_matches('.').to_lowercase();
        let v4 = v.parse::<Ipv4Addr>().ok().map(u32::from);
        self.exclusions.iter().any(|e| match e {
            Exclusion::Text(t) => v == *t || (kind == Kind::Host && v.ends_with(&format!(".{t}"))),
            Exclusion::V4Net(net, mask) => v4.is_some_and(|a| a & mask == *net),
        })
    }

    /// The token for `original`, or None when it is excluded or already a token.
    fn token(&mut self, kind: Kind, original: &str) -> Option<String> {
        let original = original.trim();
        if original.is_empty() || HAS_TOKEN.is_match(original) || self.excluded(kind, original) {
            return None;
        }
        let key = norm(kind, original);
        if let Some(&i) = self.map.get(&(kind, key.clone())) {
            self.replacements += 1;
            self.entries[i].count += 1;
            return Some(self.entries[i].token.clone());
        }
        let fake = match (kind, &self.key) {
            (Kind::Ip, Some(k)) => fake_ip(k, original),
            (Kind::Mac, Some(k)) => fake::fake_mac(k, original),
            _ => None,
        };
        let token = match fake {
            // Protocol constants and documentation addresses stay as they are.
            Some(f) if f.eq_ignore_ascii_case(original) => return None,
            Some(f) => f,
            None => {
                let n = self.counters.entry(kind).or_insert(0);
                *n += 1;
                format!("[{}-{}]", kind.prefix(), n)
            }
        };
        self.replacements += 1;
        self.map.insert((kind, key), self.entries.len());
        self.entries.push(MappingEntry {
            kind,
            original: original.to_string(),
            token: token.clone(),
            count: 1,
        });
        Some(token)
    }

    fn token_or(&mut self, kind: Kind, original: &str) -> String {
        self.token(kind, original)
            .unwrap_or_else(|| original.to_string())
    }

    /// A manual rule with a fixed replacement still shows in the preview.
    fn fixed(&mut self, original: &str, replacement: &str) -> String {
        self.replacements += 1;
        let key = (Kind::Custom, format!("{original}\u{0}{replacement}"));
        if let Some(&i) = self.map.get(&key) {
            self.entries[i].count += 1;
        } else {
            self.map.insert(key, self.entries.len());
            self.entries.push(MappingEntry {
                kind: Kind::Custom,
                original: original.to_string(),
                token: replacement.to_string(),
                count: 1,
            });
        }
        replacement.to_string()
    }

    /// Redact a whole field whose label says what it holds.
    fn whole(&mut self, kind: Kind, value: &str) -> Option<String> {
        let v = value.trim();
        if v.is_empty() || v == "-" || TOKEN.is_match(v) {
            return None;
        }
        if kind == Kind::User
            && (BUILTIN_USERS.contains(&v.to_lowercase().as_str())
                || LOGIN_RESULTS.contains(&v.to_lowercase().as_str()))
        {
            return None;
        }
        // A list ("a, b") is redacted item by item.
        if kind != Kind::Secret && v.contains(", ") {
            let parts: Vec<String> = v.split(", ").map(|p| self.token_or(kind, p)).collect();
            return Some(parts.join(", "));
        }
        self.token(kind, v)
    }

    fn text(&mut self, s: &str) -> String {
        if s.is_empty() {
            return String::new();
        }
        let mut out = s.to_string();
        // Rule replacements are held as placeholders until the end, so the
        // built-in patterns never rewrite them (a fake IP faked twice, a
        // fixed replacement that looks like a hostname).
        let hold = !s.contains([HOLD_OPEN, HOLD_CLOSE]);
        self.held.clear();

        for i in 0..self.rules.len() {
            let re = self.rules[i].re.clone();
            let replace = self.rules[i].replace.clone();
            let kind = self.rules[i].kind;
            out = re
                .replace_all(&out, |c: &Captures| {
                    let m = &c[0];
                    if HAS_TOKEN.is_match(m) {
                        return m.to_string();
                    }
                    let r = if replace.is_empty() {
                        self.token_or(kind, m)
                    } else {
                        self.fixed(m, &replace)
                    };
                    if hold {
                        self.held.push(r);
                        format!("{HOLD_OPEN}{}{HOLD_CLOSE}", self.held.len() - 1)
                    } else {
                        r
                    }
                })
                .into_owned();
        }

        if self.opts.secrets {
            out = PRIVATE_KEY
                .replace_all(&out, |_: &Captures| {
                    self.private_keys += 1;
                    self.replacements += 1;
                    "[PRIVATE KEY REMOVED]".to_string()
                })
                .into_owned();
            out = self.credentials_in_commands(&out);
            out = FORTI_ENC
                .replace_all(&out, |c: &Captures| {
                    let v = c[2].trim_matches('"');
                    format!("{}{}", &c[1], self.token_or(Kind::Secret, v))
                })
                .into_owned();
            out = SECRET_XML
                .replace_all(&out, |c: &Captures| {
                    let v = c[2].trim();
                    if !c[1].eq_ignore_ascii_case(&c[3]) || v.is_empty() {
                        return c[0].to_string();
                    }
                    let t = self.token_or(Kind::Secret, v);
                    format!("<{}>{t}</{}>", &c[1], &c[3])
                })
                .into_owned();
            out = SECRET_CONFIG
                .replace_all(&out, |c: &Captures| {
                    let quoted = c[4].starts_with('"');
                    let v = c[4].trim_matches('"');
                    // Already replaced (a removed key block or a token).
                    if v.is_empty() || v.starts_with('[') || HAS_TOKEN.is_match(v) {
                        return c[0].to_string();
                    }
                    let t = self.token_or(Kind::Secret, v);
                    let t = if quoted { format!("\"{t}\"") } else { t };
                    format!("{}{}{}{t}", &c[1], &c[2], &c[3])
                })
                .into_owned();
            out = SECRET_KV
                .replace_all(&out, |c: &Captures| {
                    let Some(strength) = secret_name(&c[2]) else {
                        return c[0].to_string();
                    };
                    let raw = &c[4];
                    let q = match raw.chars().next() {
                        Some(ch @ ('"' | '\'')) if raw.len() >= 2 && raw.ends_with(ch) => {
                            ch.to_string()
                        }
                        _ => String::new(),
                    };
                    let v = &raw[q.len()..raw.len() - q.len()];
                    if !secret_value(v, strength) {
                        return c[0].to_string();
                    }
                    let t = self.token_or(Kind::Secret, v);
                    format!("{}{}{}{q}{t}{q}", &c[1], &c[2], &c[3])
                })
                .into_owned();
            out = WEBHOOK_PATH
                .replace_all(&out, |c: &Captures| {
                    format!("{}{}", &c[1], self.token_or(Kind::Secret, &c[2]))
                })
                .into_owned();
            out = SECRET_STANDALONE
                .replace_all(&out, |c: &Captures| match (c.get(1), c.get(2)) {
                    // Keep the `Bearer ` scheme so the header still reads.
                    (Some(scheme), Some(v)) => format!(
                        "{}{}",
                        scheme.as_str(),
                        self.token_or(Kind::Secret, v.as_str())
                    ),
                    _ => self.token_or(Kind::Secret, &c[0]),
                })
                .into_owned();
            out = SECRET_HASH
                .replace_all(&out, |c: &Captures| self.token_or(Kind::Secret, &c[0]))
                .into_owned();
        }

        if self.opts.certificates {
            out = CERTIFICATE
                .replace_all(&out, |_: &Captures| {
                    self.certificates += 1;
                    self.replacements += 1;
                    "[CERTIFICATE REMOVED]".to_string()
                })
                .into_owned();
        }

        out = self.forti_context(&out);

        if self.opts.usernames {
            out = CISCO_USER
                .replace_all(&out, |c: &Captures| {
                    let quoted = c[2].starts_with('"');
                    let v = c[2].trim_matches('"');
                    match self.whole(Kind::User, v) {
                        Some(t) if quoted => format!("{}\"{t}\"{}", &c[1], &c[3]),
                        Some(t) => format!("{}{t}{}", &c[1], &c[3]),
                        None => c[0].to_string(),
                    }
                })
                .into_owned();
            out = SET_USER
                .replace_all(&out, |c: &Captures| {
                    let quoted = c[2].starts_with('"');
                    let v = c[2].trim_matches('"');
                    match self.whole(Kind::User, v) {
                        Some(t) if quoted => format!("{}\"{t}\"", &c[1]),
                        Some(t) => format!("{}{t}", &c[1]),
                        None => c[0].to_string(),
                    }
                })
                .into_owned();
        }

        if self.opts.hostnames {
            out = self.host_commands(&out);
        }

        if self.opts.serials {
            out = SERIAL_KV
                .replace_all(&out, |c: &Captures| {
                    let v = c[3].trim_matches('"');
                    if !v.bytes().any(|b| b.is_ascii_digit()) {
                        return c[0].to_string();
                    }
                    format!("{}{}{}", &c[1], &c[2], self.token_or(Kind::Serial, v))
                })
                .into_owned();
            out = SERIAL
                .replace_all(&out, |c: &Captures| self.token_or(Kind::Serial, &c[0]))
                .into_owned();
        }

        if self.opts.emails {
            out = EMAIL
                .replace_all(&out, |c: &Captures| {
                    // `root@192.0.2.1` is an account at an address, not an email.
                    if c[2].parse::<Ipv4Addr>().is_ok()
                        || self.excluded(Kind::Host, &c[2])
                        || self.excluded(Kind::User, &c[0])
                    {
                        return c[0].to_string();
                    }
                    self.emails += 1;
                    let user = self.token_or(Kind::User, &format!("{}@{}", &c[1], &c[2]));
                    let host = self.token_or(Kind::Host, &c[2]);
                    // The address as a whole maps to one user token; its domain
                    // keeps the same host token used elsewhere in the report.
                    format!("{user}@{host}")
                })
                .into_owned();
        }

        if self.opts.pii {
            out = self.pii(&out);
        }

        if self.opts.ips {
            out = V4_RUN
                .replace_all(&out, |c: &Captures| {
                    let m = &c[0];
                    match m.parse::<Ipv4Addr>() {
                        Ok(ip) if !keep_v4(ip) => self.token_or(Kind::Ip, m),
                        _ => m.to_string(),
                    }
                })
                .into_owned();
            out = V6_RUN
                .replace_all(&out, |c: &Captures| {
                    // A sentence may end right after the address.
                    let m = c[0].trim_end_matches('.');
                    let tail = &c[0][m.len()..];
                    if m.matches(':').count() < 2 {
                        return c[0].to_string();
                    }
                    match m.parse::<Ipv6Addr>() {
                        Ok(ip) if !keep_v6(ip) => {
                            format!("{}{tail}", self.token_or(Kind::Ip, &ip.to_string()))
                        }
                        _ => c[0].to_string(),
                    }
                })
                .into_owned();
        }

        if self.opts.macs {
            out = MAC
                .replace_all(&out, |c: &Captures| self.token_or(Kind::Mac, &c[0]))
                .into_owned();
        }

        if self.opts.usernames {
            out = USER_KV
                .replace_all(&out, |c: &Captures| {
                    let v = c[3].trim_matches('"');
                    match self.whole(Kind::User, v) {
                        Some(t) => format!("{}{}{}", &c[1], &c[2], t),
                        None => c[0].to_string(),
                    }
                })
                .into_owned();
            out = USER_DOMAIN
                .replace_all(&out, |c: &Captures| {
                    let full = format!("{}\\{}", &c[2], &c[3]);
                    if BUILTIN_USERS.contains(&c[3].to_lowercase().as_str())
                        || c[2].eq_ignore_ascii_case("nt authority")
                        || c[2].eq_ignore_ascii_case("authority")
                        || self.excluded(Kind::User, &full)
                    {
                        return c[0].to_string();
                    }
                    let domain = self.token_or(Kind::Host, &c[2]);
                    let user = self.token_or(Kind::User, &c[3]);
                    format!("{}{}\\{}", &c[1], domain, user)
                })
                .into_owned();
        }

        if self.opts.hostnames {
            out = HOSTNAME
                .replace_all(&out, |c: &Captures| {
                    let m = &c[0];
                    if looks_like_host(m) {
                        self.token_or(Kind::Host, m)
                    } else {
                        m.to_string()
                    }
                })
                .into_owned();
        }
        if !self.held.is_empty() {
            let held = std::mem::take(&mut self.held);
            out = HELD
                .replace_all(&out, |c: &Captures| {
                    c[1].parse::<usize>()
                        .ok()
                        .and_then(|i| held.get(i))
                        .cloned()
                        .unwrap_or_default()
                })
                .into_owned();
        }
        out
    }

    /// Credentials in URLs and command lines: `scheme://user:pw@host`,
    /// `curl -u user:pw`, `mysql -pPW`, `sshpass -p PW`, `docker login`,
    /// `--password PW`.
    fn credentials_in_commands(&mut self, s: &str) -> String {
        let users = self.opts.usernames;
        let mut out = URL_CREDS
            .replace_all(s, |c: &Captures| {
                let pw = &c[3];
                if HAS_TOKEN.is_match(pw) {
                    return c[0].to_string();
                }
                let pw = self.token_or(Kind::Secret, pw);
                let user = match users {
                    true => self.whole(Kind::User, &c[2]),
                    false => None,
                }
                .unwrap_or_else(|| c[2].to_string());
                format!("{}{user}:{pw}@", &c[1])
            })
            .into_owned();
        out = CLI_USERPASS
            .replace_all(&out, |c: &Captures| {
                let (user, pw) = (&c[5], &c[6]);
                let numeric = |v: &str| v.bytes().all(|b| b.is_ascii_digit());
                // `-u 1000:1000` is a uid and gid.
                if (numeric(user) && numeric(pw)) || HAS_TOKEN.is_match(pw) {
                    return c[0].to_string();
                }
                let pw = self.token_or(Kind::Secret, pw);
                let user = match users {
                    true => self.whole(Kind::User, user),
                    false => None,
                }
                .unwrap_or_else(|| user.to_string());
                format!("{}{}{}{}{user}:{pw}", &c[1], &c[2], &c[3], &c[4])
            })
            .into_owned();
        for re in [&*CLI_MYSQL_P, &*CLI_SPACED_P] {
            out = re
                .replace_all(&out, |c: &Captures| {
                    let raw = &c[2];
                    let quoted = raw.len() >= 2
                        && (raw.starts_with('"') && raw.ends_with('"')
                            || raw.starts_with('\'') && raw.ends_with('\''));
                    let v = if quoted { &raw[1..raw.len() - 1] } else { raw };
                    if !secret_value(v, Strength::Strong) {
                        return c[0].to_string();
                    }
                    let t = self.token_or(Kind::Secret, v);
                    match quoted {
                        true => format!("{}{}{t}{}", &c[1], &raw[..1], &raw[..1]),
                        false => format!("{}{t}", &c[1]),
                    }
                })
                .into_owned();
        }
        out = CLI_LONG
            .replace_all(&out, |c: &Captures| {
                let Some(strength) = secret_name(&c[2]) else {
                    return c[0].to_string();
                };
                let raw = &c[4];
                let quoted = raw.len() >= 2 && (raw.starts_with('"') || raw.starts_with('\''));
                let v = if quoted { &raw[1..raw.len() - 1] } else { raw };
                if !secret_value(v, strength) {
                    return c[0].to_string();
                }
                let t = self.token_or(Kind::Secret, v);
                let t = if quoted {
                    format!("{}{t}{}", &raw[..1], &raw[..1])
                } else {
                    t
                };
                format!("{}--{}{}{t}", &c[1], &c[2], &c[3])
            })
            .into_owned();
        if users {
            out = CLI_USER
                .replace_all(&out, |c: &Captures| {
                    let raw = &c[2];
                    let v = raw.trim_matches(|ch| ch == '"' || ch == '\'');
                    match self.whole(Kind::User, v) {
                        Some(t) if v.len() != raw.len() => {
                            format!("{}{}{t}{}", &c[1], &raw[..1], &raw[..1])
                        }
                        Some(t) => format!("{}{t}", &c[1]),
                        None => c[0].to_string(),
                    }
                })
                .into_owned();
        }
        out
    }

    /// Card numbers, SSNs and phone numbers.
    fn pii(&mut self, s: &str) -> String {
        let out = CARD
            .replace_all(s, |c: &Captures| {
                let m = c.get(0).map_or(0..0, |m| m.range());
                if !stands_alone(s, m.start, m.end) || !is_card(&c[0]) {
                    return c[0].to_string();
                }
                self.token_or(Kind::Pii, &c[0])
            })
            .into_owned();
        let out2 = SSN
            .replace_all(&out, |c: &Captures| {
                let m = c.get(0).map_or(0..0, |m| m.range());
                if !stands_alone(&out, m.start, m.end) {
                    return c[0].to_string();
                }
                self.token_or(Kind::Pii, &c[0])
            })
            .into_owned();
        PHONE
            .replace_all(&out2, |c: &Captures| {
                let m = c.get(0).map_or(0..0, |m| m.range());
                let text = c[0].trim_end_matches([' ', '.', '-']);
                let end = m.start + text.len();
                if !is_phone(text) || !stands_alone(&out2, m.start, end) {
                    return c[0].to_string();
                }
                format!("{}{}", self.token_or(Kind::Pii, text), &c[0][text.len()..])
            })
            .into_owned()
    }

    /// FortiOS config context: account names under `config system admin`
    /// and `config user local`, group members, SNMP community names.
    fn forti_context(&mut self, s: &str) -> String {
        if !(self.opts.usernames || self.opts.secrets) || !s.contains("config ") {
            return s.to_string();
        }
        let mut stack: Vec<String> = Vec::new();
        let mut out = String::with_capacity(s.len());
        for line in s.split_inclusive('\n') {
            let body = line.trim_end_matches(['\r', '\n']);
            let eol = &line[body.len()..];
            let t = body.trim_start();
            let indent = &body[..body.len() - t.len()];
            let lower = t.to_ascii_lowercase();
            let mut new = None;
            if let Some(rest) = lower.strip_prefix("config ") {
                stack.push(rest.split_whitespace().collect::<Vec<_>>().join(" "));
            } else if lower == "end" {
                stack.pop();
            } else if let Some(top) = stack.last() {
                let users = self.opts.usernames;
                if users && USER_SECTIONS.contains(&top.as_str()) && lower.starts_with("edit ") {
                    new = self.forti_values(indent, &t[..5], &t[5..], Kind::User);
                } else if users && top == "user group" && lower.starts_with("set member ") {
                    new = self.forti_values(indent, &t[..11], &t[11..], Kind::User);
                } else if self.opts.secrets
                    && top == "system snmp community"
                    && lower.starts_with("set name ")
                {
                    new = self.forti_values(indent, &t[..9], &t[9..], Kind::Secret);
                }
            }
            out.push_str(new.as_deref().unwrap_or(body));
            out.push_str(eol);
        }
        out
    }

    fn forti_values(&mut self, indent: &str, kw: &str, rest: &str, kind: Kind) -> Option<String> {
        let mut changed = false;
        let mut parts = Vec::new();
        for (quoted, v) in forti_items(rest) {
            let t = self.whole(kind, v);
            changed |= t.is_some();
            let v = t.unwrap_or_else(|| v.to_string());
            parts.push(if quoted { format!("\"{v}\"") } else { v });
        }
        changed.then(|| format!("{indent}{kw}{}", parts.join(" ")))
    }

    /// Device names from hostname commands, then every other place the same
    /// name appears (prompts, log prefixes).
    fn host_commands(&mut self, s: &str) -> String {
        let mut learned: Vec<(String, String)> = Vec::new();
        let out = HOST_CMD
            .replace_all(s, |c: &Captures| {
                let quoted = c[2].starts_with('"');
                let v = c[2].trim_matches('"');
                match self.whole(Kind::Host, v) {
                    Some(t) => {
                        learned.push((v.to_string(), t.clone()));
                        if quoted {
                            format!("{}\"{t}\"", &c[1])
                        } else {
                            format!("{}{t}", &c[1])
                        }
                    }
                    None => c[0].to_string(),
                }
            })
            .into_owned();
        let out = HOST_KV
            .replace_all(&out, |c: &Captures| {
                let raw = &c[3];
                let quoted = raw.starts_with('"');
                let v = raw.trim_matches('"');
                let lower = v.to_ascii_lowercase();
                // Addresses get IP tokens; ports and URLs are not names.
                if v.parse::<std::net::IpAddr>().is_ok()
                    || v.bytes().all(|b| b.is_ascii_digit())
                    || v.contains([':', '/', '[', '$', '{'])
                    || lower == "localhost"
                    || NOT_SECRET_VALUES.contains(&lower.as_str())
                {
                    return c[0].to_string();
                }
                match self.whole(Kind::Host, v) {
                    Some(t) => {
                        if !v.contains('.') {
                            learned.push((v.to_string(), t.clone()));
                        }
                        let t = if quoted { format!("\"{t}\"") } else { t };
                        format!("{}{}{t}", &c[1], &c[2])
                    }
                    None => c[0].to_string(),
                }
            })
            .into_owned();
        let mut out = out;
        for (name, token) in learned {
            let edges = name.starts_with(|c: char| c.is_ascii_alphanumeric())
                && name.ends_with(|c: char| c.is_ascii_alphanumeric());
            if name.len() < 3 || !edges || name.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(re) = RegexBuilder::new(&format!(r"\b{}\b", regex::escape(&name)))
                .case_insensitive(true)
                .build()
            else {
                continue;
            };
            out = re
                .replace_all(&out, |_: &Captures| {
                    self.token_or(Kind::Host, &name);
                    token.clone()
                })
                .into_owned();
        }
        out
    }

    /// A value whose label (key or column header) says what it is.
    fn labelled(&mut self, label: &str, value: &str) -> String {
        let label = label.trim();
        let kind = if self.opts.secrets && KEY_SECRET.is_match(label) {
            Some(Kind::Secret)
        } else if self.opts.usernames && KEY_USER.is_match(label) {
            Some(Kind::User)
        } else if self.opts.hostnames && KEY_HOST.is_match(label) {
            Some(Kind::Host)
        } else {
            None
        };
        if let Some(kind) = kind {
            // IPs in a host column still get IP tokens.
            let is_ip = value.trim().parse::<std::net::IpAddr>().is_ok();
            if !is_ip && let Some(t) = self.whole(kind, value) {
                return t;
            }
        }
        self.text(value)
    }

    fn block(&mut self, b: &mut Block) {
        match b {
            Block::Paragraph { text } | Block::Code { text } => *text = self.text(text),
            Block::KeyValues { items } => {
                for kv in items {
                    kv.value = self.labelled(&kv.key, &kv.value);
                }
            }
            Block::Table { headers, rows } => {
                for row in rows {
                    for (i, cell) in row.iter_mut().enumerate() {
                        let header = headers.get(i).map(String::as_str).unwrap_or("");
                        *cell = self.labelled(header, cell);
                    }
                }
            }
            Block::Findings { items } => {
                for f in items {
                    f.title = self.text(&f.title);
                    f.detail = self.text(&f.detail);
                }
            }
            Block::Diff { lines } => {
                for l in lines {
                    l.text = self.text(&l.text);
                }
            }
            Block::Notes { items } => {
                for n in items {
                    n.heading = self.text(&n.heading);
                    n.text = self.text(&n.text);
                }
            }
            // Text drawn inside a picture cannot be redacted reliably.
            Block::Chart { .. } => {
                *b = Block::Paragraph {
                    text: "Graph left out of the redacted copy.".to_string(),
                };
            }
        }
    }
}

/// Redact every value in `report`: title, subtitle, section headings and
/// all block content. Column headers, keys and the tool name are kept.
pub fn redact(report: &Report, opts: &RedactOptions) -> Result<Redacted, RedactError> {
    let mut r = Redactor::new(opts)?;
    let mut out = report.clone();
    out.title = r.text(&out.title);
    out.subtitle = r.text(&out.subtitle);
    for s in &mut out.sections {
        s.title = r.text(&s.title);
        s.subtitle = r.text(&s.subtitle);
        for b in &mut s.blocks {
            r.block(b);
        }
    }
    let mut mapping = r.entries;
    mapping.sort_by(|a, b| a.kind.cmp(&b.kind).then(b.count.cmp(&a.count)));
    let mapping_truncated = mapping.len() > MAX_PREVIEW;
    mapping.truncate(MAX_PREVIEW);
    Ok(Redacted {
        report: out,
        mapping,
        mapping_truncated,
        replacements: r.replacements,
        emails: r.emails,
        private_keys: r.private_keys,
    })
}

/// Result of redacting free text in a session.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactedText {
    pub text: String,
    /// The session key, new when none (or an invalid one) was given.
    pub key: String,
    /// Every value in the session, earlier ones included (count 0 when not
    /// seen this time). Stays in memory in the app; never written to disk.
    pub mapping: Vec<MappingEntry>,
    pub replacements: usize,
    pub emails: usize,
    pub private_keys: usize,
    pub certificates: usize,
}

/// Redact free text. `seed` carries the session so far, so values seen in
/// earlier pastes keep their replacements; `key` drives fake addresses.
pub fn redact_text(
    text: &str,
    opts: &RedactOptions,
    key: &str,
    seed: &[MappingEntry],
) -> Result<RedactedText, RedactError> {
    if text.len() > MAX_TEXT {
        return Err(RedactError::TextTooLarge);
    }
    if seed.len() > MAX_SESSION {
        return Err(RedactError::SessionFull);
    }
    let key = FakeKey::from_hex(key).unwrap_or_else(FakeKey::generate);
    let mut r = Redactor::new(opts)?;
    if opts.fake_addresses {
        r.key = Some(key.clone());
    }
    r.seed(seed);
    let out = r.text(text);
    if r.entries.len() > MAX_SESSION {
        return Err(RedactError::SessionFull);
    }
    Ok(RedactedText {
        text: out,
        key: key.to_hex(),
        mapping: r.entries,
        replacements: r.replacements,
        emails: r.emails,
        private_keys: r.private_keys,
        certificates: r.certificates,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::core::{Finding, KeyValue, Section, Severity};

    #[test]
    fn graphs_are_left_out() {
        let mut r = crate::report::core::sample();
        r.sections[0]
            .blocks
            .push(crate::report::core::tests::chart("192.0.2.7 latency"));
        let out = redact(&r, &all()).unwrap();
        let last = out.report.sections[0].blocks.last().unwrap();
        assert_eq!(
            last,
            &Block::Paragraph {
                text: "Graph left out of the redacted copy.".to_string()
            }
        );
    }

    fn all() -> RedactOptions {
        RedactOptions::default()
    }

    fn one(s: &str) -> String {
        let opts = all();
        let mut r = Redactor::new(&opts).unwrap();
        r.text(s)
    }

    #[test]
    fn built_in_patterns_compile() {
        for p in [
            &*TOKEN,
            &*HAS_TOKEN,
            &*PRIVATE_KEY,
            &*SECRET_KV,
            &*SECRET_CONFIG,
            &*SECRET_STANDALONE,
            &*URL_CREDS,
            &*CLI_LONG,
            &*CLI_MYSQL_P,
            &*CLI_SPACED_P,
            &*CLI_USER,
            &*CLI_USERPASS,
            &*WEBHOOK_PATH,
            &*CARD,
            &*SSN,
            &*PHONE,
            &*HOST_KV,
            &*EMAIL,
            &*V4_RUN,
            &*V6_RUN,
            &*HOSTNAME,
            &*USER_KV,
            &*USER_DOMAIN,
            &*KEY_SECRET,
            &*KEY_USER,
            &*KEY_HOST,
        ] {
            assert!(!p.as_str().is_empty());
        }
    }

    #[test]
    fn ips_are_consistent_and_masks_kept() {
        let out = one(
            "10.1.1.5 talked to 10.1.1.6, then 10.1.1.5/24 again; mask 255.255.255.0, gw 0.0.0.0, lo 127.0.0.1",
        );
        assert_eq!(
            out,
            "[IP-1] talked to [IP-2], then [IP-1]/24 again; mask 255.255.255.0, gw 0.0.0.0, lo 127.0.0.1"
        );
        // OIDs, versions and sentence-ending dots.
        assert_eq!(
            one("OID 1.3.6.1.2.1.1.5.0 v1.2.3"),
            "OID 1.3.6.1.2.1.1.5.0 v1.2.3"
        );
        assert_eq!(one("from 192.0.2.7."), "from [IP-1].");
        assert_eq!(one("999.1.1.1"), "999.1.1.1");
    }

    #[test]
    fn ipv6_but_not_macs_or_times() {
        assert_eq!(
            one("src 2001:db8::1 and 2001:DB8:0::1"),
            "src [IP-1] and [IP-1]"
        );
        assert_eq!(
            one("mac 00:11:22:33:44:55 at 14:05:10"),
            "mac 00:11:22:33:44:55 at 14:05:10"
        );
        assert_eq!(one("listen :: and ::1"), "listen :: and ::1");
    }

    #[test]
    fn hostnames_but_not_files() {
        assert_eq!(
            one(
                "mail.corp.example.com and MAIL.corp.example.com. ran svchost.exe from report.ts on Node.js"
            ),
            "[HOST-1] and [HOST-1]. ran svchost.exe from report.ts on Node.js"
        );
        assert_eq!(one("dc01.acme.local"), "[HOST-1]");
        assert_eq!(one("e.g. this"), "e.g. this");
        assert_eq!(
            one("System.Security.Principal"),
            "System.Security.Principal"
        );
    }

    #[test]
    fn emails_share_the_domain_token() {
        let out = one("alice@acme.com wrote to bob@acme.com via mx.acme.com; alice@acme.com again");
        assert_eq!(
            out,
            "[USER-1]@[HOST-1] wrote to [USER-2]@[HOST-1] via [HOST-2]; [USER-1]@[HOST-1] again"
        );
    }

    #[test]
    fn secrets_in_config_and_kv() {
        assert_eq!(
            one("set password ENC SH2abcdef123"),
            "set password ENC [SECRET-1]"
        );
        assert_eq!(
            one("set psksecret ENC xyz=="),
            "set psksecret ENC [SECRET-1]"
        );
        assert_eq!(
            one("enable secret 5 $1$abc$def"),
            "enable secret 5 [SECRET-1]"
        );
        assert_eq!(
            one("username admin password 7 0822455D0A16"),
            "username admin password 7 [SECRET-1]"
        );
        assert_eq!(
            one("snmp-server community s3cret RO"),
            "snmp-server community [SECRET-1] RO"
        );
        assert_eq!(
            one("password=hunter2, token: \"abc def\""),
            "password=[SECRET-1], token: \"[SECRET-2]\""
        );
        assert_eq!(one("the password policy"), "the password policy");
        let key =
            "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\nBBBB\n-----END OPENSSH PRIVATE KEY-----";
        assert_eq!(
            one(&format!("key:\n{key}\nend")),
            "key:\n[PRIVATE KEY REMOVED]\nend"
        );
        assert_eq!(one("AKIAABCDEFGHIJKLMNOP"), "[SECRET-1]");
        assert_eq!(
            one("Authorization: Bearer abcdefghijklmnop1234"),
            "Authorization: Bearer [SECRET-1]"
        );
    }

    #[test]
    fn usernames() {
        assert_eq!(one("TargetUserName: alice"), "TargetUserName: [USER-1]");
        assert_eq!(one("logon by ACME\\bob"), "logon by [HOST-1]\\[USER-1]");
        assert_eq!(
            one("C:\\Windows\\System32\\cmd.exe"),
            "C:\\Windows\\System32\\cmd.exe"
        );
        assert_eq!(one("NT AUTHORITY\\SYSTEM"), "NT AUTHORITY\\SYSTEM");
        assert_eq!(one("user=SYSTEM"), "user=SYSTEM");
        // An email in a user field keeps its email tokens.
        assert_eq!(one("user=alice@acme.com"), "user=[USER-1]@[HOST-1]");
    }

    #[test]
    fn rules_and_exclusions() {
        let opts = RedactOptions {
            rules: vec![
                Rule {
                    find: "Acme Widgets".into(),
                    replace: "Customer".into(),
                    regex: false,
                    ..Rule::default()
                },
                Rule {
                    find: r"TICKET-\d+".into(),
                    replace: String::new(),
                    regex: true,
                    ..Rule::default()
                },
            ],
            exclusions: vec!["example.net".into(), "192.0.2.0/24".into()],
            ..all()
        };
        let mut r = Redactor::new(&opts).unwrap();
        assert_eq!(
            r.text("ACME widgets ticket-42 ns1.example.net 192.0.2.9 198.51.100.1"),
            "Customer [CUSTOM-1] ns1.example.net 192.0.2.9 [IP-1]"
        );
        let bad = RedactOptions {
            rules: vec![Rule {
                find: "(".into(),
                replace: String::new(),
                regex: true,
                ..Rule::default()
            }],
            ..all()
        };
        assert!(matches!(
            Redactor::new(&bad),
            Err(RedactError::BadRegex(1, _))
        ));
        let empty = RedactOptions {
            rules: vec![Rule {
                find: "x*".into(),
                replace: String::new(),
                regex: true,
                ..Rule::default()
            }],
            ..all()
        };
        assert!(matches!(
            Redactor::new(&empty),
            Err(RedactError::EmptyRule(1))
        ));
    }

    #[test]
    fn categories_can_be_turned_off() {
        let opts = RedactOptions {
            hostnames: false,
            ips: false,
            ..all()
        };
        let mut r = Redactor::new(&opts).unwrap();
        assert_eq!(
            r.text("host.acme.com 10.0.0.1 password=x"),
            "host.acme.com 10.0.0.1 password=[SECRET-1]"
        );
    }

    #[test]
    fn whole_report_with_labels_and_mapping() {
        let report = Report {
            title: "Scan of fw1.acme.com".into(),
            subtitle: "10.9.9.1".into(),
            generated: "now".into(),
            tool: "Port Scanner".into(),
            sections: vec![Section {
                title: "Hosts".into(),
                blocks: vec![
                    Block::KeyValues {
                        items: vec![
                            KeyValue {
                                key: "Community".into(),
                                value: "public".into(),
                            },
                            KeyValue {
                                key: "Computer".into(),
                                value: "WS01".into(),
                            },
                            KeyValue {
                                key: "Target".into(),
                                value: "10.9.9.1".into(),
                            },
                        ],
                    },
                    Block::Table {
                        headers: vec!["User".into(), "Host".into()],
                        rows: vec![
                            vec!["alice".into(), "10.9.9.1".into()],
                            vec!["-".into(), "WS01, WS02".into()],
                        ],
                    },
                    Block::Findings {
                        items: vec![Finding {
                            severity: Severity::Warn,
                            category: String::new(),
                            title: "fw1.acme.com open".into(),
                            detail: String::new(),
                        }],
                    },
                ],
                ..Default::default()
            }],
        };
        let out = redact(&report, &all()).unwrap();
        assert_eq!(out.report.title, "Scan of [HOST-1]");
        assert_eq!(out.report.subtitle, "[IP-1]");
        let Block::KeyValues { items } = &out.report.sections[0].blocks[0] else {
            panic!()
        };
        assert_eq!(items[0].value, "[SECRET-1]");
        assert_eq!(items[1].value, "[HOST-2]");
        assert_eq!(items[2].value, "[IP-1]");
        let Block::Table { rows, .. } = &out.report.sections[0].blocks[1] else {
            panic!()
        };
        assert_eq!(rows[0], vec!["[USER-1]", "[IP-1]"]);
        assert_eq!(rows[1], vec!["-", "[HOST-2], [HOST-3]"]);
        let Block::Findings { items } = &out.report.sections[0].blocks[2] else {
            panic!()
        };
        assert_eq!(items[0].title, "[HOST-1] open");
        // The mapping is for preview; the report itself holds no originals.
        let json = serde_json::to_string(&out.report).unwrap();
        for m in &out.mapping {
            assert!(!json.contains(&m.original), "{} leaked", m.original);
        }
        assert_eq!(out.report.tool, "Port Scanner");
        let ip = out.mapping.iter().find(|m| m.token == "[IP-1]").unwrap();
        assert_eq!(ip.count, 3);
    }

    #[test]
    fn rendered_exports_hold_no_originals() {
        use crate::report::core::{Format, render};
        let report = Report {
            title: "Event log: dc01.acme.local".into(),
            subtitle: String::new(),
            generated: "now".into(),
            tool: "Windows Event Log".into(),
            sections: vec![Section {
                title: "Matching events".into(),
                blocks: vec![
                    Block::Table {
                        headers: vec!["Time".into(), "ID".into(), "Computer".into(), "Details".into()],
                        rows: vec![vec![
                            "2026-11-13 14:05:10 UTC".into(),
                            "4624".into(),
                            "DC01".into(),
                            "Logon: TargetUserName: jsmith, from 203.0.113.5 (ACME\\jsmith)".into(),
                        ]],
                    },
                    Block::Code {
                        text: "config system admin\n  edit admin\n    set password ENC SH2xyz\n  next\nend".into(),
                    },
                    Block::Paragraph { text: "Contact it@acme.com or 2001:db8:1::25.".into() },
                ],
                ..Default::default()
            }],
        };
        let out = redact(&report, &all()).unwrap();
        let originals = [
            "dc01.acme.local",
            "DC01",
            "jsmith",
            "203.0.113.5",
            "SH2xyz",
            "it@acme.com",
            "acme.com",
            "2001:db8:1::25",
            "ACME\\",
        ];
        for format in [Format::Html, Format::Markdown, Format::Text] {
            let text = String::from_utf8(render(&out.report, format).unwrap()).unwrap();
            for o in originals {
                assert!(!text.contains(o), "{o} leaked into {format:?}");
            }
            assert!(text.contains("[USER-1]") && text.contains("4624"));
        }
        assert!(!render(&out.report, Format::Pdf).unwrap().is_empty());
    }

    #[test]
    fn notes_are_redacted() {
        use crate::report::core::NoteEntry;
        let report = Report {
            title: "t".into(),
            subtitle: String::new(),
            generated: String::new(),
            tool: String::new(),
            sections: vec![Section {
                blocks: vec![Block::Notes {
                    items: vec![NoteEntry {
                        heading: "Nov 14, fw1.acme.com".into(),
                        text: "Called alice@acme.com; 10.2.3.4 still drops, password=hunter2"
                            .into(),
                    }],
                }],
                ..Default::default()
            }],
        };
        let out = redact(&report, &all()).unwrap();
        let Block::Notes { items } = &out.report.sections[0].blocks[0] else {
            panic!()
        };
        assert_eq!(items[0].heading, "Nov 14, [HOST-1]");
        assert!(
            !items[0].text.contains("acme")
                && !items[0].text.contains("10.2.3.4")
                && !items[0].text.contains("hunter2")
        );
    }

    #[test]
    fn limits() {
        let many = RedactOptions {
            rules: vec![
                Rule {
                    find: "a".into(),
                    ..Default::default()
                };
                MAX_RULES + 1
            ],
            ..all()
        };
        assert!(matches!(
            Redactor::new(&many),
            Err(RedactError::TooManyRules)
        ));
        let long = RedactOptions {
            rules: vec![Rule {
                find: "a".repeat(MAX_RULE_LEN + 1),
                ..Default::default()
            }],
            ..all()
        };
        assert!(matches!(
            Redactor::new(&long),
            Err(RedactError::RuleTooLong(1))
        ));
    }

    fn text_opts() -> RedactOptions {
        RedactOptions {
            macs: true,
            serials: true,
            certificates: true,
            fake_addresses: true,
            ..all()
        }
    }

    const KEY: &str = "0101010101010101010101010101010101010101010101010101010101010101";

    #[test]
    fn fortios_config_text() {
        let cfg = "\
FW-LAB01 # show full-configuration
config system global
    set hostname \"FW-LAB01\"
    set admin-sport 8443
end
config system admin
    edit \"admin\"
        set password ENC SH2aaaabbbbcccc
    next
    edit \"jdoe\"
        set password ENC SH2ddddeeeeffff
    next
end
config user local
    edit \"svc-backup\"
        set passwd ENC Zm9vYmFy
    next
end
config user group
    edit \"vpn-users\"
        set member \"svc-backup\" \"jdoe\"
    next
end
config system snmp community
    edit 1
        set name \"n0tpublic\"
    next
end
config vpn certificate local
    edit \"srv\"
        set private-key \"-----BEGIN ENCRYPTED PRIVATE KEY-----
QUJD
-----END ENCRYPTED PRIVATE KEY-----\"
        set certificate \"-----BEGIN CERTIFICATE-----
REVG
-----END CERTIFICATE-----\"
    next
end
Serial-Number: FGT60FTK21000123
config system interface
    edit \"port1\"
        set ip 10.20.30.1 255.255.255.0
        set macaddr 00:09:0f:aa:bb:cc
    next
end
";
        let r = redact_text(cfg, &text_opts(), KEY, &[]).unwrap();
        let out = &r.text;
        for leaked in [
            "FW-LAB01",
            "SH2aaaa",
            "SH2dddd",
            "jdoe",
            "svc-backup",
            "Zm9vYmFy",
            "n0tpublic",
            "QUJD",
            "REVG",
            "FGT60FTK21000123",
            "10.20.30.1",
            "aa:bb:cc",
        ] {
            assert!(!out.contains(leaked), "{leaked} leaked:\n{out}");
        }
        assert!(out.contains("[HOST-1] # show full-configuration"), "{out}");
        assert!(out.contains("set hostname \"[HOST-1]\""));
        assert!(out.contains("edit \"admin\""));
        assert!(out.contains("set password ENC [SECRET-1]"));
        assert!(
            out.contains("set member \"[USER-2]\" \"[USER-1]\""),
            "{out}"
        );
        assert!(out.contains("set name \"[SECRET-"));
        assert!(
            out.contains("set private-key \"[PRIVATE KEY REMOVED]\""),
            "{out}"
        );
        assert!(out.contains("[CERTIFICATE REMOVED]"));
        assert!(out.contains("Serial-Number: [SERIAL-1]"));
        assert!(out.contains("set ip 10.") && out.contains(".1 255.255.255.0"));
        assert!(out.contains("set macaddr 00:09:0f:"));
        assert!(out.contains("set admin-sport 8443"));
        assert_eq!(r.certificates, 1);
        assert_eq!(r.private_keys, 1);
        assert_eq!(r.key, KEY);
    }

    #[test]
    fn sessions_carry_over() {
        let a = redact_text(
            "ping 10.9.8.7 as alice@acme.com, password=x1",
            &text_opts(),
            "",
            &[],
        )
        .unwrap();
        assert_eq!(a.key.len(), 64);
        let b = redact_text(
            "10.9.8.7 again, bob@acme.com, password=x2",
            &text_opts(),
            &a.key,
            &a.mapping,
        )
        .unwrap();
        let fake = a.mapping.iter().find(|m| m.kind == Kind::Ip).unwrap();
        assert!(b.text.starts_with(&fake.token), "{}", b.text);
        assert!(b.text.contains("[USER-2]@[HOST-1]"), "{}", b.text);
        assert!(b.text.contains("password=[SECRET-2]"));
        // Earlier values stay in the mapping with a zero count this time.
        let x1 = b.mapping.iter().find(|m| m.original == "x1").unwrap();
        assert_eq!(x1.count, 0);
        // Tokens mode numbers addresses instead.
        let t = redact_text(
            "10.9.8.7 00:09:0f:aa:bb:cc",
            &RedactOptions {
                fake_addresses: false,
                ..text_opts()
            },
            "",
            &[],
        )
        .unwrap();
        assert_eq!(t.text, "[IP-1] [MAC-1]");
    }

    #[test]
    fn text_limits() {
        let big = "a".repeat(MAX_TEXT + 1);
        assert_eq!(
            redact_text(&big, &text_opts(), "", &[]).unwrap_err(),
            RedactError::TextTooLarge
        );
        // Report redaction keeps its old defaults.
        let d = RedactOptions::default();
        assert!(!d.macs && !d.serials && !d.certificates && !d.fake_addresses);
    }

    /// Every value in `secrets` must be gone from the output.
    fn assert_gone(out: &str, secrets: &[&str]) {
        for v in secrets {
            assert!(!out.contains(v), "{v} left in:\n{out}");
        }
    }

    #[test]
    fn fortios_secrets_all_forms() {
        let cfg = "\
config system admin
    edit \"netops\"
        set password ENC SH2nlSm9QL9tapcHPXIqAXvX7vB=
    next
end
config vpn ipsec phase1-interface
    edit \"to-branch\"
        set psksecret ENC wQ8Ff1Xb0aQ==
    next
end
config system snmp user
    edit \"snmpv3\"
        set auth-pwd ENC abcdEFGH1234
        set priv-pwd ENC zyxwVUTS9876
    next
end
config user radius
    edit \"rad1\"
        set secret ENC qwertyQWERTY
        set secondary-secret ENC asdfASDF
    next
end
config user local
    edit \"guest1\"
        set passwd Pl41nT3xt
    next
end
config system snmp community
    edit 1
        set community \"comm-ro\"
    next
end
";
        let r = redact_text(cfg, &text_opts(), KEY, &[]).unwrap();
        assert_gone(
            &r.text,
            &[
                "SH2nlSm9",
                "wQ8Ff1",
                "abcdEFGH",
                "zyxwVUTS",
                "qwertyQ",
                "asdfASDF",
                "Pl41nT3xt",
                "comm-ro",
                "netops",
                "snmpv3",
                "guest1",
            ],
        );
        assert!(r.text.contains("set password ENC [SECRET-1]"));
        assert!(r.text.contains("set community \"[SECRET-"));
    }

    #[test]
    fn cisco_secrets_all_forms() {
        let cfg = "\
hostname CORE-SW1
enable secret 9 $9$abcdefghijkl$mnopqrstuvwxyz0123456789ABCDEF
enable password Cisco123
username jdoe privilege 15 secret 5 $1$abcd$XYZxyz0123456789
username ops privilege 15 algorithm-type scrypt secret Scrypt99
username admin password 7 0822455D0A16
line vty 0 4
 password 7 094F471A1A0A
 password Vty0nly
snmp-server community S3cr3tRO RO
snmp-server community Wr1teMe RW 10
snmp-server user mon grp v3 auth sha AuthPw123 priv aes 128 PrivPw456
key chain OSPF
 key 1
  key-string 7 121A0C041104
crypto isakmp key Sup3rK3y address 198.51.100.7
crypto keyring KR
 pre-shared-key address 198.51.100.8 key Ke1ringK
tunnel-group 198.51.100.9 ipsec-attributes
 ikev1 pre-shared-key AsaPsk01
 ikev2 remote-authentication pre-shared-key PskTwo
tacacs-server key Tac4csK3y
radius-server key Rad1usK3y
tacacs-server host 10.1.1.20 key T4cKey2
tacacs server TAC1
 key 7 0507070D2D4D
 ip ospf message-digest-key 1 md5 OspfMd5
ntp authentication-key 1 md5 NtpK3y 7
";
        let r = redact_text(cfg, &text_opts(), KEY, &[]).unwrap();
        assert_gone(
            &r.text,
            &[
                "CORE-SW1",
                "$9$",
                "Cisco123",
                "$1$",
                "Scrypt99",
                "0822455D",
                "094F471A",
                "Vty0nly",
                "S3cr3tRO",
                "Wr1teMe",
                "AuthPw123",
                "PrivPw456",
                "121A0C04",
                "Sup3rK3y",
                "Ke1ringK",
                "AsaPsk01",
                "PskTwo",
                "Tac4csK3y",
                "Rad1usK3y",
                "T4cKey2",
                "0507070D",
                "OspfMd5",
                "NtpK3y",
                "jdoe",
            ],
        );
        // Structure is kept: key IDs, privilege levels, types, the RO flag.
        for kept in [
            " key 1\n",
            "privilege 15 secret 5 [SECRET-",
            "password 7 [SECRET-",
            "] RO\n",
            "username admin password",
            "auth sha [SECRET-",
            "priv aes 128 [SECRET-",
            "address 198.51.100.",
        ] {
            assert!(r.text.contains(kept), "{kept} missing in:\n{}", r.text);
        }
    }

    #[test]
    fn panos_and_junos_secrets() {
        let cfg = "\
<entry name=\"admin\"><phash>$1$saltsalt$abcdefghijklmnopqrstuv</phash></entry>
<pre-shared-key><key>-AQ==abcdEFGHijkl==</key></pre-shared-key>
<password>xmlpass</password><secret>xmlsecret</secret>
set network ike gateway gw1 authentication pre-shared-key key -AQ==PanKey==
set shared server-profile radius r1 server s1 secret RadSecret1
set mgt-config users opsuser phash $5$abc$defghijkl
set deviceconfig system hostname PA-EDGE-1
set system host-name junos-fw1
set system root-authentication encrypted-password \"$6$juniper$abcdefghijk\"
set system login user jdoe authentication encrypted-password \"$6$x$yz0123456\"
set snmp community JunComm authorization read-only
set security ike policy p1 pre-shared-key ascii-text \"$9$abcDEF123ghi\"
authentication-key \"$9$hierKeyValue\";
";
        let r = redact_text(cfg, &text_opts(), KEY, &[]).unwrap();
        assert_gone(
            &r.text,
            &[
                "saltsalt",
                "abcdEFGH",
                "xmlpass",
                "xmlsecret",
                "PanKey",
                "RadSecret1",
                "defghijkl",
                "PA-EDGE-1",
                "junos-fw1",
                "juniper",
                "yz0123456",
                "JunComm",
                "abcDEF123",
                "hierKeyValue",
                "opsuser",
                "jdoe",
            ],
        );
        assert!(r.text.contains("pre-shared-key key [SECRET-"));
        assert!(r.text.contains("ascii-text \"[SECRET-"));
        assert!(r.text.contains("<phash>[SECRET-"));
    }

    #[test]
    fn generic_secrets() {
        let text = "\
password=hunter2
passwd: hunter3
secret: hunter4
api_key=AbCdEf123456
\"password\": \"jsonpw\", \"token\": \"jsontok\"
token: tok_abcdef123456
Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA1234
-----END RSA PRIVATE KEY-----
-----BEGIN CERTIFICATE-----
MIIBszCCAVmgAwIBAgIU
-----END CERTIFICATE-----
";
        let r = redact_text(text, &text_opts(), KEY, &[]).unwrap();
        assert_gone(
            &r.text,
            &[
                "hunter",
                "AbCdEf",
                "jsonpw",
                "jsontok",
                "tok_abc",
                "abcdefghijklmnop",
                "MIIEow",
                "MIIBsz",
            ],
        );
        assert!(r.text.contains("Bearer [SECRET-"));
        assert_eq!(r.private_keys, 1);
        assert_eq!(r.certificates, 1);
        // Same value, same token.
        let r = redact_text("password=x1y2 and secret: x1y2", &text_opts(), KEY, &[]).unwrap();
        assert_eq!(r.text, "password=[SECRET-1] and secret: [SECRET-1]");
    }

    #[test]
    fn ips_in_every_shape() {
        let text = "\
host 10.0.0.5/24 port 10.0.0.6:443 \"10.0.0.7\" (10.0.0.8), [10.0.0.9]; 10.0.0.10.
route 10.20.0.0 255.255.0.0 10.20.30.254
peer 192.0.2.10 198.51.100.7 203.0.113.10
ipv6 2001:db8:10:20::5/64 fe80::1c2b:3cff:fe4d:5e6f%eth0 2600:1f18:aaaa:1::10 [2600:1f18:aaaa:1::11]:443
";
        let r = redact_text(text, &text_opts(), KEY, &[]).unwrap();
        assert_gone(
            &r.text,
            &[
                "10.0.0.5/",
                "10.0.0.6:",
                "\"10.0.0.7\"",
                "(10.0.0.8)",
                "[10.0.0.9]",
                "10.0.0.10.",
                "10.20.0.0",
                "10.20.30.254",
                "192.0.2.10",
                "198.51.100.7",
                "203.0.113.10",
                "2001:db8:10:20::5",
                "fe4d:5e6f",
                "1f18:aaaa",
            ],
        );
        // Shapes survive: prefix, port, quotes, brackets, zone, mask.
        for kept in [
            "/24 port",
            ":443 \"",
            "\" (",
            "), [",
            "]; ",
            " 255.255.0.0 ",
            "/64 ",
            "%eth0",
            "]:443",
        ] {
            assert!(r.text.contains(kept), "{kept} missing in:\n{}", r.text);
        }
        // Numbered tokens replace them too.
        let opts = RedactOptions {
            fake_addresses: false,
            ..text_opts()
        };
        let r = redact_text("a 192.0.2.10 b 192.0.2.10/32", &opts, KEY, &[]).unwrap();
        assert_eq!(r.text, "a [IP-1] b [IP-1]/32");
    }

    fn manual(find: &str, kind: Option<Kind>) -> Rule {
        Rule {
            find: find.into(),
            kind,
            exact: true,
            ..Rule::default()
        }
    }

    #[test]
    fn manual_rules_by_kind() {
        let opts = RedactOptions {
            rules: vec![
                manual("BranchOffice7", Some(Kind::Host)),
                manual("s3cr3t-phrase", Some(Kind::Secret)),
                manual("Project Falcon", None),
                manual("10.9.9.9", Some(Kind::Ip)),
            ],
            ..text_opts()
        };
        let text = "set alias BranchOffice7 note s3cr3t-phrase for Project Falcon; \
                    project falcon stays; gw 10.9.9.9 and 10.9.9.9; host BranchOffice7.";
        let r = redact_text(text, &opts, KEY, &[]).unwrap();
        assert_gone(
            &r.text,
            &[
                "BranchOffice7",
                "s3cr3t-phrase",
                "Project Falcon",
                "10.9.9.9",
            ],
        );
        // Exact case only.
        assert!(r.text.contains("project falcon stays"));
        assert!(r.text.contains("[HOST-1]") && r.text.contains("[SECRET-1]"));
        assert!(r.text.contains("[CUSTOM-1]"));
        // The IP is faked once, not again by the IP pass, and consistently.
        let ip = r.mapping.iter().find(|m| m.original == "10.9.9.9").unwrap();
        assert_eq!(ip.kind, Kind::Ip);
        assert_eq!(r.text.matches(ip.token.as_str()).count(), 2);
        let back = crate::tools::obfuscator::core::restore(&r.text, &r.mapping, true);
        assert_eq!(back.text, text);
        // A manual secret shares its token with the same value found by pattern.
        let r = redact_text("password=s3cr3t-phrase s3cr3t-phrase", &opts, KEY, &[]).unwrap();
        assert_eq!(r.text, "password=[SECRET-1] [SECRET-1]");
    }

    #[test]
    fn keep_list_covers_secrets_and_hosts() {
        let opts = RedactOptions {
            exclusions: vec!["public".into(), "ntp.example.com".into()],
            ..text_opts()
        };
        let r = redact_text(
            "snmp-server community public RO\nntp server ntp.example.com\npassword=other",
            &opts,
            KEY,
            &[],
        )
        .unwrap();
        assert_eq!(
            r.text,
            "snmp-server community public RO\nntp server ntp.example.com\npassword=[SECRET-1]"
        );
    }

    /// Text options with PII on, as the Obfuscator runs them.
    fn obf_opts() -> RedactOptions {
        RedactOptions {
            pii: true,
            fake_addresses: false,
            ..text_opts()
        }
    }

    fn obf(s: &str) -> String {
        redact_text(s, &obf_opts(), KEY, &[]).unwrap().text
    }

    /// Joins pieces at runtime so no literal in this file looks like a live
    /// provider credential to a secret scanner.
    fn cat(parts: &[&str]) -> String {
        parts.concat()
    }

    #[test]
    fn env_style_names() {
        let lines = [
            ("DB_PASSWORD=mIIXgrf9#IF$TQZ5", "mIIXgrf9"),
            (
                "AWS_SECRET_ACCESS_KEY=6zyBe4oKtr7lgdUDj+cRPQSrkekRAiz3C/Onf0jz",
                "6zyBe4",
            ),
            ("GITLAB_TOKEN=abcDEF123ghiJKL456", "abcDEF"),
            ("STRIPE_SECRET_KEY=whatever_value_1", "whatever_value_1"),
            ("STRIPE_PUBLISHABLE_KEY=pubvalue12345", "pubvalue"),
            ("GOOGLE_API_KEY=googlevalue123", "googlevalue"),
            ("SENDGRID_API_KEY=sgvalue.part.two", "sgvalue"),
            (
                "TWILIO_AUTH_TOKEN=d2b1fe69b5cca1861aac914d8d2f7623",
                "d2b1fe69",
            ),
            (
                "AZURE_CLIENT_SECRET=paKi3I97ILgwE~vstw7YbsYgxwNyqsgtBWn3XxdJ",
                "paKi3I97",
            ),
            ("JWT_SECRET=343494cb260b4f72bf3af0", "343494cb"),
            ("export VAULT_TOKEN=vaultvalue123", "vaultvalue"),
            ("session_id=7354a6d092e7e73c57834ed0c37d522f", "7354a6d0"),
            ("SESSION_ID: 99887766554433", "99887766"),
            ("bind_password: 'Bnd!pass99'", "Bnd!pass99"),
            ("ANTHROPIC_API_KEY=abc-def-ghi-jkl-", "abc-def"),
            ("dbPassword=camelValue1", "camelValue1"),
            ("clientSecret: camelValue2", "camelValue2"),
        ];
        for (line, secret) in lines {
            let out = obf(line);
            assert!(!out.contains(secret), "{line} -> {out}");
            assert!(out.contains("[SECRET-1]"), "{line} -> {out}");
        }
        // The trailing dash is part of the value, not left behind.
        assert_eq!(
            obf("ANTHROPIC_API_KEY=abc-def-ghi-jkl-"),
            "ANTHROPIC_API_KEY=[SECRET-1]"
        );
        assert_eq!(
            obf("bind_password: 'Bnd!pass99'"),
            "bind_password: '[SECRET-1]'"
        );
        assert_eq!(
            obf("export VAULT_TOKEN=vaultvalue123"),
            "export VAULT_TOKEN=[SECRET-1]"
        );
    }

    #[test]
    fn bare_key_variants() {
        assert_eq!(obf("key=ew0alcEkugk2xL0pETGOIdaW"), "key=[SECRET-1]");
        assert_eq!(obf("KEY: IoRujKsJpw3Y0wLyjDBQSzdD"), "KEY: [SECRET-1]");
        assert_eq!(
            obf("Key = \"6z1b7PSXNf6rAtxhal9ZZgAV\""),
            "Key = \"[SECRET-1]\""
        );
        assert_eq!(obf("pass=dJAB4hNzuA0t"), "pass=[SECRET-1]");
        assert_eq!(obf("X-API-Key: abcdef123456"), "X-API-Key: [SECRET-1]");
        assert_eq!(obf("--password=hunter22"), "--password=[SECRET-1]");
    }

    #[test]
    fn secret_names_and_values() {
        for name in [
            "keyboard_layout",
            "primary_key_column",
            "password_policy",
            "version",
            "build",
            "monkey",
            "client_id",
            "token_url",
            "AWS_ACCESS_KEY_ID",
            "password_min_length",
            "bypass",
            "no-password",
            "password-stdin",
        ] {
            assert_eq!(secret_name(name), None, "{name}");
        }
        for name in [
            "DB_PASSWORD",
            "x-api-key",
            "session_id",
            "bind_password",
            "apiKey",
            "psk",
        ] {
            assert!(secret_name(name).is_some(), "{name}");
        }
        assert_eq!(secret_name("key"), Some(Strength::Weak));
        assert_eq!(secret_name("api_key"), Some(Strength::Strong));
        assert!(!secret_value("true", Strength::Strong));
        assert!(!secret_value("12", Strength::Weak));
        assert!(!secret_value("${DB_PASSWORD}", Strength::Strong));
        assert!(secret_value("123456", Strength::Strong));
        for control in [
            "version=10.2.4",
            "build=1234",
            "keyboard_layout=us",
            "monkey=true",
            "primary_key_column=id",
            "password_policy=min-length 12",
            "The key takeaway is to rotate passwords every 90 days.",
            "client_id=abc123def456",
            "auth: success",
            "pass_through=true",
        ] {
            assert_eq!(obf(control), control);
        }
    }

    #[test]
    fn credentials_in_urls() {
        assert_eq!(
            obf("postgres://dbadmin:IZXewF2hjrLgRh@db.example.com:5432/inventory"),
            "postgres://[USER-1]:[SECRET-1]@[HOST-1]:5432/inventory"
        );
        let out = obf(
            "MONGO_URI=mongodb+srv://svc_app:KX6UhlSmKAQVz0ViLM@cluster0.example.com/prod?retryWrites=true",
        );
        assert_gone(&out, &["svc_app", "KX6Uhl", "cluster0"]);
        assert!(
            out.starts_with(
                "MONGO_URI=mongodb+srv://[USER-1]:[SECRET-1]@[HOST-1]/prod?retryWrites=true"
            ),
            "{out}"
        );
        assert_eq!(
            obf("redis://:j3zZmIHkKlm3@192.0.2.12:6379/0"),
            "redis://:[SECRET-1]@[IP-1]:6379/0"
        );
        assert_eq!(
            obf("git clone https://oauth2:uTCVNtXuS9a3@git.example.com/team/repo.git"),
            "git clone https://[USER-1]:[SECRET-1]@[HOST-1]/team/repo.git"
        );
        // Ports and plain URLs are not credentials.
        assert_eq!(obf("http://192.0.2.1:8080/x"), "http://[IP-1]:8080/x");
    }

    #[test]
    fn credentials_on_command_lines() {
        assert_eq!(
            obf("curl -u admin:m2DyExSxUa7I https://192.0.2.44/api/status"),
            "curl -u admin:[SECRET-1] https://[IP-1]/api/status"
        );
        assert_eq!(
            obf("mysql -h 192.0.2.15 -u dbuser -pvEKFICaEeTtloI prod_db"),
            "mysql -h [IP-1] -u [USER-1] -p[SECRET-1] prod_db"
        );
        assert_eq!(obf("mysql -P 3306 -p prod"), "mysql -P 3306 -p prod");
        assert_eq!(
            obf("mysqldump --password=Dump99pw --user=bk db"),
            "mysqldump --password=[SECRET-1] --user=[USER-1] db"
        );
        assert_eq!(
            obf("sshpass -p 'hQ3llVY9qufx' ssh root@192.0.2.254"),
            "sshpass -p '[SECRET-1]' ssh root@[IP-1]"
        );
        assert_eq!(
            obf("docker login -u ci_bot -p B4PJVfg5WfQfm1 registry.example.com"),
            "docker login -u [USER-1] -p [SECRET-1] [HOST-1]"
        );
        assert_eq!(
            obf("vault login --token s3cr3tvalue"),
            "vault login --token [SECRET-1]"
        );
        assert_eq!(obf("ssh -p 2222 host"), "ssh -p 2222 host");
        assert_eq!(
            obf("docker run -u 1000:1000 img"),
            "docker run -u 1000:1000 img"
        );
        let out =
            obf("curl -H \"Authorization: Basic YWRtaW46cGFzc3dvcmQ=\" https://api.example.com");
        assert!(out.contains("Basic [SECRET-1]\""), "{out}");
    }

    #[test]
    fn provider_token_formats() {
        let tokens = [
            cat(&["gl", "pat-", "aAHVs6yuAcvZvdrov4-x"]),
            cat(&["sk", "_test_", "AhGyJvIRX7zl1V3Uy18Jw7lx"]),
            cat(&["sk", "_live_", "AhGyJvIRX7zl1V3Uy18Jw7lx"]),
            cat(&["pk", "_test_", "ZACoCXSEwr0kGUWM6TSy8Fcj"]),
            cat(&["rk", "_live_", "ZACoCXSEwr0kGUWM6TSy8Fcj"]),
            cat(&["AI", "za", "KWVu3N78CUKKd7VTMFbbqtcvgaA7TUe-xEb"]),
            cat(&[
                "SG",
                ".J3Rgm5NHF_1HRfd2evFr0R",
                ".rJcvfc-h671VvLxjrn0T46JG5KtOre0-D6IdOo-qJIn",
            ]),
            cat(&["hv", "s.", "Ia1o2v4aNdykgPWGCwVFYaDR"]),
            cat(&["hv", "b.", "Ia1o2v4aNdykgPWGCwVFYaDR"]),
            cat(&["gh", "p_", "abcdefghijklmnopqrstuvwxyz0123456789"]),
            cat(&["xo", "xb-", "1234567890-abcdefghij"]),
            cat(&["AK", "IA", "ABCDEFGHIJKLMNOP"]),
            cat(&["sk", "-proj-", "abcdefghijklmnopqrstuvwx"]),
            cat(&["sk", "-ant-api03-", "abcdefghijklmnopqrstuvwx-"]),
        ];
        for t in &tokens {
            let out = obf(&format!("found {t} in the log"));
            assert_eq!(out, "found [SECRET-1] in the log", "{t}");
        }
        let hook = cat(&[
            "https://hooks.slack.com/services/",
            "TUFD1FAGB/BFBK6C4DM6V/",
            "m5WEvZE6w8QcytWMO8zf8sl2",
        ]);
        let out = obf(&format!("post to {hook}"));
        assert_gone(&out, &["TUFD1FAGB", "m5WEvZE6"]);
        assert!(out.contains("/services/[SECRET-1]"), "{out}");
    }

    #[test]
    fn quoted_values_keep_quotes() {
        let line = r#"{"client_id": "f3dcb09b-bceb-3f4a", "client_secret": "cs-123456789", "api_key": "ak987654321", "n": 5}"#;
        let out = obf(line);
        assert_eq!(
            out,
            r#"{"client_id": "f3dcb09b-bceb-3f4a", "client_secret": "[SECRET-1]", "api_key": "[SECRET-2]", "n": 5}"#
        );
        assert!(serde_json::from_str::<serde_json::Value>(&out).is_ok());
        assert_eq!(obf("password = 'a b c'"), "password = '[SECRET-1]'");
    }

    #[test]
    fn pii_cards_ssns_phones() {
        assert_eq!(
            obf("Card 4111 1111 1111 1111  exp 12/29"),
            "Card [PII-1]  exp 12/29"
        );
        assert_eq!(obf("card 5555-5555-5555-4444"), "card [PII-1]");
        assert_eq!(obf("amex 378282246310005."), "amex [PII-1].");
        assert_eq!(obf("SSN 000-12-3456"), "SSN [PII-1]");
        assert_eq!(obf("phone +1-555-010-0235"), "phone [PII-1]");
        assert_eq!(obf("call (555) 010-0235 now"), "call [PII-1] now");
        assert_eq!(obf("tel +44 20 7946 0958, ext 2"), "tel [PII-1], ext 2");
        assert_eq!(obf("or 555-010-0235"), "or [PII-1]");
        // Not PII: Luhn failures, dates, times, versions, ports, epoch
        // milliseconds, MACs and addresses.
        for keep in [
            "4111 1111 1111 1112",
            "2026-12-09T14:02:11Z",
            "2026-12-09 14:02:11+0000",
            "v10.2.4 build 1234",
            "port 8443",
            "ts 1765288931000",
            "seq 12345678901234",
            "@@ -1,5 +1,7 @@",
            "+10000000 bytes",
            "OID 1.3.6.1.2.1.1.5.0",
        ] {
            assert_eq!(obf(keep), keep);
        }
        assert_eq!(obf("mac 00:11:22:33:44:55"), "mac [MAC-1]");
        // Off by default for report export.
        assert!(!RedactOptions::default().pii);
        let r = redact_text("SSN 000-12-3456", &text_opts(), KEY, &[]).unwrap();
        assert_eq!(r.text, "SSN 000-12-3456");
    }

    #[test]
    fn host_fields() {
        assert_eq!(
            obf("lease to host=LAPTOP-XM7GAU; LAPTOP-XM7GAU renewed"),
            "lease to host=[HOST-1]; [HOST-1] renewed"
        );
        assert_eq!(obf("devname=\"FW-EDGE-2\""), "devname=\"[HOST-1]\"");
        assert_eq!(obf("hostname: ws-0042"), "hostname: [HOST-1]");
        assert_eq!(
            obf("host: 192.0.2.21\nport: 8443"),
            "host: [IP-1]\nport: 8443"
        );
        assert_eq!(obf("host=localhost"), "host=localhost");
    }

    #[test]
    fn fortios_api_key_and_community_by_default() {
        let cfg = "\
config system api-user
    edit \"automation\"
        set api-key Fq8h3kd92kdLx0
    next
end
config system snmp community
    edit 1
        set name \"c0mmTest77\"
    next
end
";
        // Default options, as a report export runs them.
        let opts = RedactOptions::default();
        let r = redact_text(cfg, &opts, KEY, &[]).unwrap();
        assert_gone(&r.text, &["Fq8h3kd92kdLx0", "c0mmTest77"]);
        assert!(r.text.contains("set api-key [SECRET-"), "{}", r.text);
        assert!(r.text.contains("set name \"[SECRET-"), "{}", r.text);
        assert_eq!(obf("set token Tk99abcd"), "set token [SECRET-1]");
        assert_eq!(
            obf("set client-secret Cs99abcd"),
            "set client-secret [SECRET-1]"
        );
    }

    /// A document shaped like a real test file, every value fake: no secret
    /// survives anywhere, controls are byte-identical, the JSON still parses.
    #[test]
    fn end_to_end_document() {
        let gl = cat(&["gl", "pat-", "aAHVs6yuAcvZvdrov4-x"]);
        let gh = cat(&["gh", "p_", "Zx9yW8vU7tS6rQ5pO4nM3lK2jI1hG0fEdCbA"]);
        let akia = cat(&["AK", "IA", "QWERTYUIOPASDFGH"]);
        let xoxb = cat(&["xo", "xb-", "2345678901-0987654321-AbCdEfGhIjKl"]);
        let hook = cat(&[
            "https://hooks.slack.com/services/",
            "TUFD1FAGB/BFBK6C4DM6V/",
            "m5WEvZE6w8QcytWMO8zf8sl2",
        ]);
        let sk_stripe = cat(&["sk", "_test_", "AhGyJvIRX7zl1V3Uy18Jw7lx"]);
        let pk_stripe = cat(&["pk", "_test_", "ZACoCXSEwr0kGUWM6TSy8Fcj"]);
        let openai = cat(&["sk", "-proj-", "Gh7Jk8Lm9Nb0Vc1Xz2As3Df4"]);
        let anthropic = cat(&["sk", "-ant-api03-", "Qw1Er2Ty3Ui4Op5As6Df7Gh8-"]);
        let google = cat(&["AI", "za", "KWVu3N78CUKKd7VTMFbbqtcvgaA7TUe-xEb"]);
        let sendgrid = cat(&[
            "SG",
            ".J3Rgm5NHF_1HRfd2evFr0R",
            ".rJcvfc-h671VvLxjrn0T46JG5KtOre0-D6IdOo-qJIn",
        ]);
        let vault = cat(&["hv", "s.", "Ia1o2v4aNdykgPWGCwVFYaDR"]);
        let jwt = cat(&[
            "ey",
            "JhbGciOiJIUzI1NiJ9.",
            "ey",
            "JzdWIiOiIxMjM0NTY3ODkwIn0.",
            "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        ]);
        let controls = "\
version=10.2.4
build=1234
keyboard_layout=us
monkey=true
primary_key_column=id
password_policy=min-length 12
The key takeaway is to rotate passwords every 90 days.";
        let json = r#"{"client_id": "f3dcb09b-bceb-3f4a-70b2-0426ad9600ae", "client_secret": "Jc8sKe9dLf0gMh1i", "api_key": "Ak2bLc3dMe4fNg5h", "endpoint": "https://203.0.113.31/api/v2"}"#;
        let doc = format!(
            "\
########## .env style ##########
APP_ENV=production
API_KEY=Ap1Key2Value3Here
SECRET_KEY=Se1Cr2Et3Key4Val
DB_PASSWORD=mIIXgrf9#IF$TQZ5
DATABASE_URL=postgres://dbadmin:IZXewF2hjrLgRh@10.183.142.40:5432/inventory
MONGO_URI=mongodb+srv://svc_app:KX6UhlSmKAQVz0ViLM@cluster0.example.com/prod?retryWrites=true
REDIS_URL=redis://:j3zZmIHkKlm3qxYsb1ZC5A80@192.168.123.12:6379/0
AWS_ACCESS_KEY_ID={akia}
AWS_SECRET_ACCESS_KEY=6zyBe4oKtr7lgdUDj+cRPQSrkekRAiz3C/Onf0jz
GITHUB_TOKEN={gh}
GITLAB_TOKEN={gl}
SLACK_BOT_TOKEN={xoxb}
SLACK_WEBHOOK={hook}
STRIPE_SECRET_KEY={sk_stripe}
STRIPE_PUBLISHABLE_KEY={pk_stripe}
OPENAI_API_KEY={openai}
ANTHROPIC_API_KEY={anthropic}
GOOGLE_API_KEY={google}
SENDGRID_API_KEY={sendgrid}
TWILIO_AUTH_TOKEN=d2b1fe69b5cca1861aac914d8d2f7623
AZURE_CLIENT_SECRET=paKi3I97ILgwE~vstw7YbsYgxwNyqsgtBWn3XxdJ
JWT_SECRET=343494cb260b4f72bf3af0bede9e4ec69595a86411d53053cb82eea46aebabba

########## YAML ##########
services:
  api:
    host: 172.26.245.21
    port: 8443
    auth:
      username: svc_api
      password: Yp4ssW0rdY4ml
      token: {jwt}
  ldap:
    url: ldaps://dc01.corp.example.com:636
    bind_dn: \"CN=svc_ldap,OU=Service Accounts,DC=corp,DC=example,DC=local\"
    bind_password: 'Bnd!Pw0rd#77'

########## JSON ##########
{json}

########## FortiGate config ##########
config system admin
    edit \"admin\"
        set password ENC SH2FakeHashValue0001
    next
end
config vpn ipsec phase1-interface
    edit \"HQ-to-Branch\"
        set remote-gw 203.0.113.52
        set psksecret ENC FakePskEncValue0002
    next
end
config system snmp community
    edit 1
        set name \"c0mmUn1tyF4ke\"
    next
end
config system api-user
    edit \"automation\"
        set api-key Fq8h3kd92kdLx0Wq
    next
end

########## Cisco IOS ##########
hostname CORE-RTR-01
enable secret 9 $9$FakeSaltValue$FakeHashValueAbCdEf0123456789
username netadmin privilege 15 password 7 0822455D0A16
snmp-server community R0c0mmF4ke RO
tacacs-server host 10.135.134.50 key T4c4csF4keK3y
crypto isakmp key Is4kmpF4keK3y address 192.0.2.76

########## Palo Alto / Juniper ##########
set mgt-config users admin phash $1$fakesalt$FakePanHashValue0123
set system root-authentication encrypted-password \"$6$fakesalt$FakeJunosHash0123\"
set security ike policy IKE-POL pre-shared-key ascii-text \"$9$FakeJunosPsk0123\"

########## Shell history / CLI ##########
curl -H \"Authorization: Bearer {openai}\" https://api.example.com/v1/users
curl -u admin:m2DyExSxUa7I https://10.0.0.244/api/status
mysql -h 10.27.0.15 -u root -pvEKFICaEeTtloI prod_db
sshpass -p 'hQ3llVY9qufx' ssh root@192.168.68.254
export VAULT_TOKEN={vault}
docker login -u ci_bot -p B4PJVfg5WfQfm1grfQvbZndTCchG47Un registry.example.com
git clone https://oauth2:uTCVNtXuS9a3mSIPanWL@git.example.com/team/repo.git

########## Logs ##########
2026-12-09T14:02:15Z WARN  auth  user=msmith@example.com src=198.51.100.150 password=L0gP4ssF4ke login=failed
2026-12-09T14:03:01Z DEBUG api   request headers: X-API-Key: XaPiK3yF4keValue
2026-12-09T14:03:44Z INFO  dhcp  lease 192.168.192.105 to 56:84:80:ad:90:95 host=LAPTOP-XM7GAU
2026-12-09T14:04:20Z ERROR db    connection failed: Server=10.183.142.41;Database=crm;User Id=sa;Password=C0nnStrF4ke;
2026-12-09T14:05:33Z INFO  vpn   tunnel up peer=203.0.113.160 local=198.51.100.45 psk=VpnPskF4ke99

########## Keyword variants ##########
key=ew0alcEkugk2xL0pETGOIdaW
KEY: IoRujKsJpw3Y0wLyjDBQSzdD
Key = \"6z1b7PSXNf6rAtxhal9ZZgAV\"
apikey=Ap1k3yV4riant
api-key: ApiDashV4riant
x-api-key=XApiV4riant
access_token=AccTokV4riant
refresh_token: RefTokV4riant
passwd=PasswdV4riant
pwd: PwdV4riant
pass=dJAB4hNzuA0t
Password:ColonV4riant
secret=SecretV4riant
private_key=PrivKeyV4riant
auth_token=AuthTokV4riant
session_id=7354a6d092e7e73c57834ed0c37d522f

########## PII ##########
Contact: Jane Doe <jane.doe@example.com>, phone +1-555-010-0235
SSN (fake test): 000-12-3456
Card (Visa test number): 4111 1111 1111 1111  exp 12/29  cvv 123
Office: (555) 010-0199, London +44 20 7946 0958

########## Private key block ##########
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAAFakeKeyBody
-----END OPENSSH PRIVATE KEY-----

########## Controls: should NOT be redacted ##########
{controls}
"
        );
        let opts = RedactOptions {
            pii: true,
            ..text_opts()
        };
        let r = redact_text(&doc, &opts, KEY, &[]).unwrap();
        let out = &r.text;
        let secrets = [
            "Ap1Key2Value3Here",
            "Se1Cr2Et3Key4Val",
            "mIIXgrf9",
            "IZXewF2hjrLgRh",
            "dbadmin",
            "KX6UhlSmKAQVz0ViLM",
            "svc_app",
            "j3zZmIHkKlm3qxYsb1ZC5A80",
            &akia,
            "6zyBe4oKtr7lgdUDj",
            &gh,
            &gl,
            &xoxb,
            "TUFD1FAGB",
            "m5WEvZE6w8QcytWMO8zf8sl2",
            &sk_stripe,
            &pk_stripe,
            &openai,
            &anthropic,
            &google,
            &sendgrid,
            "d2b1fe69b5cca",
            "paKi3I97ILgwE",
            "343494cb260b",
            "172.26.245.21",
            "Yp4ssW0rdY4ml",
            &jwt,
            "dc01.corp",
            "Bnd!Pw0rd#77",
            "Jc8sKe9dLf0gMh1i",
            "Ak2bLc3dMe4fNg5h",
            "203.0.113.31",
            "SH2FakeHashValue0001",
            "FakePskEncValue0002",
            "c0mmUn1tyF4ke",
            "Fq8h3kd92kdLx0Wq",
            "CORE-RTR-01",
            "FakeSaltValue",
            "0822455D0A16",
            "netadmin",
            "R0c0mmF4ke",
            "T4c4csF4keK3y",
            "Is4kmpF4keK3y",
            "FakePanHashValue",
            "FakeJunosHash",
            "FakeJunosPsk",
            "m2DyExSxUa7I",
            "vEKFICaEeTtloI",
            "hQ3llVY9qufx",
            &vault,
            "ci_bot",
            "B4PJVfg5WfQfm1grfQvbZndTCchG47Un",
            "uTCVNtXuS9a3mSIPanWL",
            "msmith",
            "L0gP4ssF4ke",
            "XaPiK3yF4keValue",
            "LAPTOP-XM7GAU",
            "C0nnStrF4ke",
            "VpnPskF4ke99",
            "ew0alcEkugk2xL0pETGOIdaW",
            "IoRujKsJpw3Y0wLyjDBQSzdD",
            "6z1b7PSXNf6rAtxhal9ZZgAV",
            "Ap1k3yV4riant",
            "ApiDashV4riant",
            "XApiV4riant",
            "AccTokV4riant",
            "RefTokV4riant",
            "PasswdV4riant",
            "PwdV4riant",
            "dJAB4hNzuA0t",
            "ColonV4riant",
            "SecretV4riant",
            "PrivKeyV4riant",
            "AuthTokV4riant",
            "7354a6d092e7e73c57834ed0c37d522f",
            "jane.doe",
            "555-010-0235",
            "000-12-3456",
            "4111 1111 1111 1111",
            "010-0199",
            "7946 0958",
            "FakeKeyBody",
            "56:84:80:ad:90:95",
            "10.183.142.4",
            "192.168.123.12",
            "10.135.134.50",
            "10.0.0.244",
            "10.27.0.15",
            "192.168.68.254",
            "198.51.100.150",
        ];
        assert_gone(out, &secrets);
        // No fragment of a secret is left right after a token.
        assert!(!out.contains("]-\n"), "{out}");
        // Controls are byte-identical.
        assert!(out.ends_with(&format!("{controls}\n")), "{out}");
        for line in controls.lines() {
            assert!(out.lines().any(|l| l == line), "{line} changed:\n{out}");
        }
        // The JSON line still parses, with its quotes and keys kept.
        let json_out = out
            .lines()
            .find(|l| l.starts_with("{\"client_id\""))
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(json_out).unwrap();
        assert!(v["client_secret"].as_str().unwrap().starts_with("[SECRET-"));
        assert_eq!(v["client_id"], "f3dcb09b-bceb-3f4a-70b2-0426ad9600ae");
        // Structure stays readable.
        for kept in [
            "APP_ENV=production",
            "port: 8443",
            "set password ENC [SECRET-",
            "Server=",
            ";Database=crm;User Id=[USER-",
            ";Password=[SECRET-",
            "login=failed",
            "mysql -h ",
            " -p[SECRET-",
            "sshpass -p '[SECRET-",
            "exp 12/29",
        ] {
            assert!(out.contains(kept), "{kept} missing:\n{out}");
        }
    }
}
