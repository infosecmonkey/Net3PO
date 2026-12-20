//! Tauri commands for Config Templates.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::core::{self, MAX_ROWS, MAX_TOTAL_OUTPUT, RenderRequest, RenderResult};

/// Largest file opened (template, CSV, YAML or JSON).
const MAX_OPEN: u64 = 10 * 1024 * 1024;

/// Render the template for every row.
#[tauri::command]
pub async fn templates_render(request: RenderRequest) -> Result<RenderResult, String> {
    tauri::async_runtime::spawn_blocking(move || core::render(&request))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

/// One file to write into a folder.
#[derive(Debug, Deserialize)]
pub struct OutFile {
    pub name: String,
    pub contents: String,
}

#[derive(Debug, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct WriteResult {
    pub written: usize,
    pub skipped: Vec<String>,
}

/// A plain file name inside `dir`, or an error. No folders, no "..".
fn target(dir: &Path, name: &str) -> Result<PathBuf, String> {
    let bad = name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || name
            .chars()
            .any(|c| c.is_control() || "/\\:*?\"<>|".contains(c));
    if bad {
        return Err(format!(
            "\"{}\" is not a plain file name.",
            name.chars().take(60).collect::<String>()
        ));
    }
    Ok(dir.join(name))
}

/// File names in `names` that already exist in `dir`.
#[tauri::command]
pub fn templates_existing(dir: String, names: Vec<String>) -> Result<Vec<String>, String> {
    if names.len() > MAX_ROWS {
        return Err("Too many files.".into());
    }
    let dir = PathBuf::from(dir);
    let mut out = Vec::new();
    for n in names {
        if target(&dir, &n)?.exists() {
            out.push(n);
        }
    }
    Ok(out)
}

/// Write one file per row into `dir`. Existing files are skipped unless `overwrite`.
#[tauri::command]
pub fn templates_write(
    dir: String,
    files: Vec<OutFile>,
    overwrite: bool,
) -> Result<WriteResult, String> {
    if files.len() > MAX_ROWS {
        return Err("Too many files.".into());
    }
    if files.iter().map(|f| f.contents.len()).sum::<usize>() > MAX_TOTAL_OUTPUT {
        return Err("The output is too large to save.".into());
    }
    let dir = PathBuf::from(dir);
    if !dir.is_dir() {
        return Err("Pick an existing folder.".into());
    }
    let mut res = WriteResult::default();
    for f in &files {
        let path = target(&dir, &f.name)?;
        if path.exists() && !overwrite {
            res.skipped.push(f.name.clone());
            continue;
        }
        std::fs::write(&path, &f.contents)
            .map_err(|e| format!("Could not write {}: {e}", f.name))?;
        res.written += 1;
    }
    Ok(res)
}

/// Read a template or variables file.
#[tauri::command]
pub fn templates_read_file(path: String) -> Result<String, String> {
    let meta = std::fs::metadata(&path).map_err(|e| format!("Could not open {path}: {e}"))?;
    if meta.len() > MAX_OPEN {
        return Err(format!(
            "The file is larger than {} MB.",
            MAX_OPEN / 1024 / 1024
        ));
    }
    let bytes = std::fs::read(&path).map_err(|e| format!("Could not read {path}: {e}"))?;
    String::from_utf8(bytes).map_err(|_| "The file is not UTF-8 text.".to_string())
}

/// Save a template or combined output.
#[tauri::command]
pub fn templates_save_text(path: String, contents: String) -> Result<(), String> {
    if contents.len() > MAX_TOTAL_OUTPUT {
        return Err("The file is too large to save.".into());
    }
    std::fs::write(&path, contents).map_err(|e| format!("Could not save {path}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_plain_names_only() {
        let dir = std::env::temp_dir().join(format!("n3-tpl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.to_string_lossy().to_string();
        let files = vec![OutFile {
            name: "a.txt".into(),
            contents: "one".into(),
        }];
        assert_eq!(templates_write(d.clone(), files, false).unwrap().written, 1);
        assert_eq!(
            templates_existing(d.clone(), vec!["a.txt".into(), "b.txt".into()]).unwrap(),
            vec!["a.txt"]
        );
        let again = vec![OutFile {
            name: "a.txt".into(),
            contents: "two".into(),
        }];
        assert_eq!(
            templates_write(d.clone(), again, false).unwrap().skipped,
            vec!["a.txt"]
        );
        assert_eq!(std::fs::read_to_string(dir.join("a.txt")).unwrap(), "one");
        let evil = vec![OutFile {
            name: "../x.txt".into(),
            contents: "no".into(),
        }];
        assert!(templates_write(d.clone(), evil, true).is_err());
        assert!(
            templates_write(
                d,
                vec![OutFile {
                    name: "..".into(),
                    contents: String::new()
                }],
                true
            )
            .is_err()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
