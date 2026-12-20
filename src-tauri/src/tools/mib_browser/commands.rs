//! Tauri commands for the MIB browser. Imported MIB modules are copied, one
//! file per module, into `mibs/` in the app data folder and loaded again at
//! startup. Every change also refreshes the shared name registry that SNMP
//! Walk and the trap receiver use for names and INTEGER labels.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::Serialize;
use tauri::{AppHandle, Manager, State};

use super::core::{self, MibStore, ModuleInfo, NodeDetail, TreeItem};
use crate::store::commands::app_data_dir;
use crate::tools::snmp_walk::commands::MibState;
use crate::tools::snmp_walk::core::Mib;

/// Files looked at per folder import, and folder depth.
const MAX_FOLDER_FILES: usize = 5000;
const MAX_DEPTH: usize = 4;
const MAX_SEARCH: usize = 200;

#[derive(Default)]
struct Inner {
    store: MibStore,
    loaded: bool,
}

/// The MIB library and its parsed tree.
#[derive(Default)]
pub struct MibLibrary(Mutex<Inner>);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LibraryView {
    pub modules: Vec<ModuleInfo>,
    pub nodes: usize,
    pub folder: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Skipped {
    pub file: String,
    pub reason: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportReport {
    pub imported: Vec<String>,
    pub skipped: Vec<Skipped>,
    /// Files in a folder that were not MIBs (not listed one by one).
    pub not_mib: usize,
    pub library: LibraryView,
}

fn library_dir(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(app_data_dir(app)?.join("mibs"))
}

/// A safe file name for a module: letters, digits, `-` and `_`.
fn file_name(module: &str) -> String {
    let mut s: String = module
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(100)
        .collect();
    if s.is_empty() {
        s.push_str("module");
    }
    s.push_str(".mib");
    s
}

/// Rebuild the shared names (builtins plus the library) and INTEGER labels.
fn sync_names(store: &MibStore, mib: &MibState) {
    let mut m = Mib::with_builtins();
    for (name, oid) in store.names() {
        m.insert(name, oid.to_vec());
    }
    m.set_enums(store.enum_map());
    *mib.0.lock().unwrap() = m;
}

/// Load the library folder once (at startup, or on first use).
fn ensure_loaded(app: &AppHandle, inner: &mut Inner, mib: &MibState) {
    if inner.loaded {
        return;
    }
    inner.loaded = true;
    let Ok(dir) = library_dir(app) else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    files.sort();
    let mut all = Vec::new();
    for p in files.into_iter().take(MAX_FOLDER_FILES) {
        if let Ok(text) = read_limited(&p)
            && let Ok(mods) = core::parse(&text)
        {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            all.push((mods, name));
        }
    }
    for (mods, name) in all {
        inner.store.add_quiet(mods, &name);
    }
    inner.store.rebuild_now();
    sync_names(&inner.store, mib);
}

/// Load the library in the background at startup, so SNMP Walk and the trap
/// receiver have the names before the MIB browser is opened.
pub fn load_at_startup(app: &AppHandle) {
    let app = app.clone();
    std::thread::spawn(move || {
        let lib = app.state::<MibLibrary>();
        let mib = app.state::<MibState>();
        let mut inner = lib.0.lock().unwrap();
        ensure_loaded(&app, &mut inner, &mib);
    });
}

fn read_limited(p: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(p).map_err(|e| e.to_string())?;
    if meta.len() > core::MAX_FILE as u64 {
        return Err("larger than 4 MB".into());
    }
    let bytes = std::fs::read(p).map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn view(app: &AppHandle, store: &MibStore) -> LibraryView {
    LibraryView {
        modules: store.modules_info(),
        nodes: store.node_count(),
        folder: library_dir(app)
            .map(|d| d.display().to_string())
            .unwrap_or_default(),
    }
}

/// Parse files and copy each module into the library.
fn import_files(
    app: &AppHandle,
    inner: &mut Inner,
    mib: &MibState,
    files: &[PathBuf],
    report_not_mib: bool,
) -> Result<ImportReport, String> {
    let dir = library_dir(app)?;
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("could not create {}: {e}", dir.display()))?;
    let mut imported = Vec::new();
    let mut skipped = Vec::new();
    let mut not_mib = 0usize;
    for p in files {
        let shown = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| p.display().to_string());
        let text = match read_limited(p) {
            Ok(t) => t,
            Err(reason) => {
                skipped.push(Skipped {
                    file: shown,
                    reason,
                });
                continue;
            }
        };
        let mods = match core::parse(&text) {
            Ok(m) if !m.is_empty() => m,
            Ok(_) => {
                if report_not_mib {
                    skipped.push(Skipped {
                        file: shown,
                        reason: "no MIB module found (expected NAME DEFINITIONS ::= BEGIN ... END)"
                            .into(),
                    });
                } else {
                    not_mib += 1;
                }
                continue;
            }
            Err(reason) => {
                skipped.push(Skipped {
                    file: shown,
                    reason,
                });
                continue;
            }
        };
        for m in mods {
            let fname = file_name(&m.name);
            let (a, b) = m.span;
            let body = text.get(a..b).unwrap_or(&text);
            if let Err(e) = std::fs::write(dir.join(&fname), format!("{body}\n")) {
                skipped.push(Skipped {
                    file: shown.clone(),
                    reason: format!("could not save {fname}: {e}"),
                });
                continue;
            }
            imported.push(m.name.clone());
            inner.store.add_quiet(vec![m], &fname);
        }
    }
    inner.store.rebuild_now();
    sync_names(&inner.store, mib);
    Ok(ImportReport {
        imported,
        skipped,
        not_mib,
        library: view(app, &inner.store),
    })
}

fn collect_folder(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > MAX_DEPTH || out.len() >= MAX_FOLDER_FILES {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut list: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    list.sort();
    for p in list {
        if out.len() >= MAX_FOLDER_FILES {
            return;
        }
        let hidden = p
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with('.'));
        if hidden {
            continue;
        }
        // Do not follow links out of the chosen folder.
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.is_dir() {
            collect_folder(&p, depth + 1, out);
        } else if meta.is_file() {
            out.push(p);
        }
    }
}

/// The library: modules, node count and folder.
#[tauri::command]
pub fn mib_library(
    app: AppHandle,
    lib: State<'_, MibLibrary>,
    mib: State<'_, MibState>,
) -> LibraryView {
    let mut inner = lib.0.lock().unwrap();
    ensure_loaded(&app, &mut inner, &mib);
    view(&app, &inner.store)
}

/// Import MIB files (each may hold several modules).
#[tauri::command]
pub fn mib_import(
    app: AppHandle,
    lib: State<'_, MibLibrary>,
    mib: State<'_, MibState>,
    paths: Vec<String>,
) -> Result<ImportReport, String> {
    let mut inner = lib.0.lock().unwrap();
    ensure_loaded(&app, &mut inner, &mib);
    let files: Vec<PathBuf> = paths
        .iter()
        .take(MAX_FOLDER_FILES)
        .map(PathBuf::from)
        .collect();
    import_files(&app, &mut inner, &mib, &files, true)
}

/// Import every MIB in a folder and its subfolders. Files that are not MIBs
/// are counted, not listed.
#[tauri::command]
pub fn mib_import_folder(
    app: AppHandle,
    lib: State<'_, MibLibrary>,
    mib: State<'_, MibState>,
    path: String,
) -> Result<ImportReport, String> {
    let dir = PathBuf::from(&path);
    if !dir.is_dir() {
        return Err(format!("{path} is not a folder"));
    }
    let mut files = Vec::new();
    collect_folder(&dir, 0, &mut files);
    let mut inner = lib.0.lock().unwrap();
    ensure_loaded(&app, &mut inner, &mib);
    import_files(&app, &mut inner, &mib, &files, false)
}

/// Remove a module from the library.
#[tauri::command]
pub fn mib_remove(
    app: AppHandle,
    lib: State<'_, MibLibrary>,
    mib: State<'_, MibState>,
    module: String,
) -> Result<LibraryView, String> {
    let mut inner = lib.0.lock().unwrap();
    ensure_loaded(&app, &mut inner, &mib);
    if let Some(fname) = inner.store.remove(&module) {
        // The stored name is a bare file name in the library folder; keep
        // only its last component so nothing outside can be touched.
        if let Some(base) = Path::new(&fname).file_name() {
            let p = library_dir(&app)?.join(base);
            if p.is_file() {
                std::fs::remove_file(&p)
                    .map_err(|e| format!("could not delete {}: {e}", p.display()))?;
            }
        }
    }
    sync_names(&inner.store, &mib);
    Ok(view(&app, &inner.store))
}

/// Children of a node; an empty OID gives the roots.
#[tauri::command]
pub fn mib_children(
    app: AppHandle,
    lib: State<'_, MibLibrary>,
    mib: State<'_, MibState>,
    oid: String,
) -> Result<Vec<TreeItem>, String> {
    let mut inner = lib.0.lock().unwrap();
    ensure_loaded(&app, &mut inner, &mib);
    let arcs = if oid.trim().is_empty() {
        Vec::new()
    } else {
        core::parse_dotted(&oid).ok_or_else(|| format!("not an OID: {oid}"))?
    };
    Ok(inner.store.children(&arcs))
}

/// Details for a name, `MODULE::name`, `name.instance` or dotted OID, plus
/// the OIDs from the root to it (to expand the tree).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DetailView {
    pub detail: Option<NodeDetail>,
    pub oid: String,
    pub ancestors: Vec<String>,
}

#[tauri::command]
pub fn mib_detail(
    app: AppHandle,
    lib: State<'_, MibLibrary>,
    mib: State<'_, MibState>,
    query: String,
) -> Result<DetailView, String> {
    let mut inner = lib.0.lock().unwrap();
    ensure_loaded(&app, &mut inner, &mib);
    let oid = inner
        .store
        .resolve(&query)
        .ok_or_else(|| format!("no node named or numbered \"{}\"", query.trim()))?;
    let detail = inner.store.detail(&oid);
    let ancestors = (1..oid.len()).map(|n| core::dotted(&oid[..n])).collect();
    Ok(DetailView {
        detail,
        oid: core::dotted(&oid),
        ancestors,
    })
}

/// Search names and OIDs, and descriptions when asked.
#[tauri::command]
pub fn mib_search(
    app: AppHandle,
    lib: State<'_, MibLibrary>,
    mib: State<'_, MibState>,
    query: String,
    descriptions: bool,
) -> Vec<TreeItem> {
    let mut inner = lib.0.lock().unwrap();
    ensure_loaded(&app, &mut inner, &mib);
    inner.store.search(&query, descriptions, MAX_SEARCH)
}

/// Import one file for SNMP Walk / the trap receiver's Load MIB button.
pub(crate) fn import_one(app: &AppHandle, path: &str) -> Result<usize, String> {
    let lib = app.state::<MibLibrary>();
    let mib = app.state::<MibState>();
    let mut inner = lib.0.lock().unwrap();
    ensure_loaded(app, &mut inner, &mib);
    let r = import_files(app, &mut inner, &mib, &[PathBuf::from(path)], true)?;
    if r.imported.is_empty() {
        return Err(r
            .skipped
            .first()
            .map(|s| format!("{}: {}", s.file, s.reason))
            .unwrap_or_else(|| "no MIB module found".into()));
    }
    Ok(r.library.nodes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_file_names() {
        assert_eq!(file_name("IF-MIB"), "IF-MIB.mib");
        assert_eq!(file_name("../../etc/passwd"), "______etc_passwd.mib");
        assert_eq!(file_name(""), "module.mib");
    }

    #[test]
    fn folder_walk_is_bounded() {
        let dir = std::env::temp_dir().join(format!("n3-mib-test-{}", std::process::id()));
        let sub = dir.join("a").join("b");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(dir.join("ONE-MIB.txt"), "x").unwrap();
        std::fs::write(sub.join("TWO-MIB"), "x").unwrap();
        std::fs::write(dir.join(".hidden"), "x").unwrap();
        let mut out = Vec::new();
        collect_folder(&dir, 0, &mut out);
        let names: Vec<String> = out
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["ONE-MIB.txt", "TWO-MIB"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
