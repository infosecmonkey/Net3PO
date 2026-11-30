use std::{env, fs, path::PathBuf, time::Duration};

fn main() {
    tauri_build::build();
    generate_oui_data();
}

/// IEEE registry CSV endpoints: MA-L (/24), MA-M (/28), MA-S (/36).
const URLS: [&str; 3] = [
    "https://standards-oui.ieee.org/oui/oui.csv",
    "https://standards-oui.ieee.org/oui28/mam.csv",
    "https://standards-oui.ieee.org/oui36/oui36.csv",
];

/// Committed IEEE snapshot, refreshed with `pnpm oui:snapshot`.
const SNAPSHOT: &str = "oui/ieee-oui.csv.gz";
const SNAPSHOT_DATE: &str = "oui/ieee-oui.date";

/// Produce `$OUT_DIR/oui_data.csv` for the crate to embed. By default this is
/// the committed IEEE snapshot in `oui/`: IEEE refuses GitHub's build machines
/// (HTTP 418), so release builds cannot fetch it. Overrides:
/// - `OUI_DATA_FILE=/path/to.csv` uses a pre-downloaded file.
/// - `OUI_OFFLINE=1` uses the small seed set (fast test builds).
/// - `OUI_REFRESH=1` fetches the live registry, falling back to the snapshot.
/// - `OUI_REQUIRE_FULL=1` fails the build instead of embedding the seed set
///   (set by the release workflow).
fn generate_oui_data() {
    for var in [
        "OUI_DATA_FILE",
        "OUI_OFFLINE",
        "OUI_REFRESH",
        "OUI_REQUIRE_FULL",
    ] {
        println!("cargo:rerun-if-env-changed={var}");
    }
    println!("cargo:rerun-if-changed=seed_oui.csv");
    println!("cargo:rerun-if-changed={SNAPSHOT}");
    println!("cargo:rerun-if-changed={SNAPSHOT_DATE}");

    let out_file = PathBuf::from(env::var("OUT_DIR").unwrap()).join("oui_data.csv");
    let seed = || include_str!("seed_oui.csv").to_string();

    let (data, source, date) = if let Ok(path) = env::var("OUI_DATA_FILE") {
        match fs::read_to_string(&path) {
            Ok(s) => (s, "file", String::new()),
            Err(e) => {
                warn(&format!(
                    "OUI_DATA_FILE '{path}' unreadable: {e}; using seed set"
                ));
                (seed(), "seed", String::new())
            }
        }
    } else if env::var_os("OUI_OFFLINE").is_some() {
        (seed(), "seed", String::new())
    } else {
        let live = if env::var_os("OUI_REFRESH").is_some() {
            fetch_all()
                .map_err(|e| warn(&format!("OUI fetch failed ({e}); using the snapshot")))
                .ok()
        } else {
            None
        };
        match live.map(Ok).unwrap_or_else(read_snapshot) {
            Ok((s, d)) => (s, "live", d),
            Err(e) => {
                warn(&format!("OUI snapshot unusable ({e}); using seed set"));
                (seed(), "seed", String::new())
            }
        }
    };

    if source == "seed" && env::var_os("OUI_REQUIRE_FULL").is_some() {
        panic!(
            "OUI_REQUIRE_FULL is set but only the seed set is available; run `pnpm oui:snapshot`"
        );
    }

    fs::write(&out_file, data).expect("write oui_data.csv");
    println!("cargo:rustc-env=OUI_SOURCE={source}");
    // IEEE date of the embedded data, so the app can tell whether the
    // registry online is newer. Empty when unknown.
    println!("cargo:rustc-env=OUI_DATE={date}");
}

/// The committed snapshot and its IEEE date.
fn read_snapshot() -> Result<(String, String), String> {
    use std::io::Read;
    let file = fs::File::open(SNAPSHOT).map_err(|e| format!("{SNAPSHOT}: {e}"))?;
    let mut csv = String::new();
    flate2::read::GzDecoder::new(file)
        .read_to_string(&mut csv)
        .map_err(|e| format!("{SNAPSHOT}: {e}"))?;
    let date = fs::read_to_string(SNAPSHOT_DATE)
        .map(|d| d.trim().to_string())
        .unwrap_or_default();
    Ok((csv, date))
}

fn warn(msg: &str) {
    println!("cargo:warning={msg}");
}

/// `Tue, 17 Nov 2026 21:01:40 GMT` as `2026-11-17`.
fn http_date(v: &str) -> Option<String> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let parts: Vec<&str> = v.split_whitespace().collect();
    let day: u32 = parts.get(1)?.parse().ok()?;
    let name = parts.get(2)?;
    let month = MONTHS.iter().position(|m| m == name)? + 1;
    let year: u32 = parts.get(3)?.parse().ok()?;
    Some(format!("{year:04}-{month:02}-{day:02}"))
}

/// The registry CSV and the newest IEEE Last-Modified date among the files.
fn fetch_all() -> Result<(String, String), String> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(20))
        .timeout_read(Duration::from_secs(90))
        .build();

    let mut out = String::new();
    let mut date = String::new();
    for url in URLS {
        let resp = agent.get(url).call().map_err(|e| format!("{url}: {e}"))?;
        if let Some(d) = resp.header("Last-Modified").and_then(http_date) {
            date = date.max(d);
        }
        let body = resp.into_string().map_err(|e| format!("{url}: {e}"))?;
        out.push_str(&body);
        if !out.ends_with('\n') {
            out.push('\n');
        }
    }
    Ok((out, date))
}
