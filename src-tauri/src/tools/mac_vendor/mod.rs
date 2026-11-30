//! MAC vendor lookup. The IEEE registry CSV is embedded at build time from
//! the committed snapshot in `oui/` (see build.rs). A newer copy downloaded from Settings, kept in the
//! app data folder, is used instead when present and valid.

pub mod commands;
pub mod core;
pub mod update;

use std::ops::Deref;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, RwLock};

use core::Database;

/// The registry CSV embedded by build.rs: the IEEE snapshot (or a fresh
/// fetch with OUI_REFRESH), a file from OUI_DATA_FILE, or a small seed set
/// with OUI_OFFLINE.
const OUI_DATA: &str = include_str!(concat!(env!("OUT_DIR"), "/oui_data.csv"));

/// Where the embedded data came from: "live" (IEEE data), "file", or "seed".
pub const OUI_SOURCE: &str = env!("OUI_SOURCE");

/// IEEE date of the embedded data (YYYY-MM-DD), empty when unknown.
pub const OUI_DATE: &str = env!("OUI_DATE");

/// The database in use and where it came from.
pub struct Loaded {
    pub db: Database,
    /// "downloaded", or the embedded data's source.
    pub source: &'static str,
    pub meta: Option<update::Meta>,
}

impl Deref for Loaded {
    type Target = Database;
    fn deref(&self) -> &Database {
        &self.db
    }
}

static DATA_DIR: OnceLock<PathBuf> = OnceLock::new();
static CURRENT: RwLock<Option<Arc<Loaded>>> = RwLock::new(None);

/// Set once at startup: where downloaded copies are kept.
pub fn set_data_dir(dir: PathBuf) {
    let _ = DATA_DIR.set(dir.join("mac-vendor"));
}

pub(crate) fn data_dir() -> Option<&'static PathBuf> {
    DATA_DIR.get()
}

fn embedded() -> Loaded {
    Loaded {
        db: Database::parse(OUI_DATA),
        source: OUI_SOURCE,
        meta: None,
    }
}

fn load() -> Loaded {
    match data_dir().and_then(|d| update::load(d)) {
        Some((db, meta)) => Loaded {
            db,
            source: "downloaded",
            meta: Some(meta),
        },
        None => embedded(),
    }
}

/// The lookup database, loaded on first use.
pub fn database() -> Arc<Loaded> {
    if let Some(l) = CURRENT.read().unwrap_or_else(|p| p.into_inner()).as_ref() {
        return l.clone();
    }
    let mut w = CURRENT.write().unwrap_or_else(|p| p.into_inner());
    w.get_or_insert_with(|| Arc::new(load())).clone()
}

/// Swap in a new database (after a download or a reset).
pub(crate) fn replace(l: Loaded) -> Arc<Loaded> {
    let l = Arc::new(l);
    *CURRENT.write().unwrap_or_else(|p| p.into_inner()) = Some(l.clone());
    l
}

pub(crate) fn reset_to_embedded() -> Arc<Loaded> {
    replace(embedded())
}

#[cfg(test)]
mod embedded_tests {
    use super::*;

    /// Guards against shipping a build whose table is only the seed set.
    #[test]
    fn embedded_snapshot_is_full_registry() {
        if OUI_SOURCE == "seed" {
            return; // OUI_OFFLINE test builds
        }
        let s = embedded().db.stats();
        assert!(s.ma_l > 20_000 && s.ma_m > 1_000 && s.ma_s > 1_000, "{s:?}");
        assert!(update::validate(&s).is_ok());
    }
}
