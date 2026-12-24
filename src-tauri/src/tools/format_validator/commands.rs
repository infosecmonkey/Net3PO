//! Tauri commands for the format validator. Thin wrappers over the core; the
//! parsing work runs on a blocking thread so large files do not stall the UI.

use serde::Serialize;

use super::core::{self, Format, MAX_INPUT_BYTES, Options, Transformed, Validation};

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| format!("validator task failed: {e}"))?
}

/// Validate `text` as `format`.
#[tauri::command]
pub async fn fv_validate(
    text: String,
    format: Format,
    options: Options,
) -> Result<Validation, String> {
    blocking(move || core::validate(&text, format, &options).map_err(|e| e.to_string())).await
}

/// Guess the format from an optional file name and the content.
#[tauri::command]
pub async fn fv_detect(text: String, file_name: Option<String>) -> Result<Format, String> {
    blocking(move || Ok(core::detect(&text, file_name.as_deref()))).await
}

/// Pretty-print in the same format. `indent` is spaces, or 0 for a tab.
#[tauri::command]
pub async fn fv_format(text: String, format: Format, indent: u8) -> Result<Transformed, String> {
    blocking(move || core::format_text(&text, format, indent).map_err(|e| e.to_string())).await
}

/// Minify JSON or XML.
#[tauri::command]
pub async fn fv_minify(text: String, format: Format) -> Result<Transformed, String> {
    blocking(move || core::minify(&text, format).map_err(|e| e.to_string())).await
}

/// Convert between YAML, JSON and TOML, from CSV, TSV and XML, and to CSV
/// and TSV. `arrays` keeps CSV rows as arrays instead of objects.
#[tauri::command]
pub async fn fv_convert(
    text: String,
    from: Format,
    to: Format,
    indent: u8,
    arrays: Option<bool>,
) -> Result<Transformed, String> {
    blocking(move || {
        core::convert(&text, from, to, indent, arrays.unwrap_or(false)).map_err(|e| e.to_string())
    })
    .await
}

/// A file read for validation.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenedFile {
    pub name: String,
    pub text: String,
    pub format: Format,
    /// True when invalid UTF-8 was replaced.
    pub lossy: bool,
}

/// Read a file chosen in the open dialog or dropped on the panel, refusing
/// files over the size limit before reading them.
#[tauri::command]
pub async fn fv_read_file(path: String) -> Result<OpenedFile, String> {
    blocking(move || {
        let meta = std::fs::metadata(&path).map_err(|e| format!("could not read {path}: {e}"))?;
        if !meta.is_file() {
            return Err(format!("{path} is not a file"));
        }
        if meta.len() > MAX_INPUT_BYTES as u64 {
            return Err(format!(
                "{path} is too large ({} bytes, limit {MAX_INPUT_BYTES})",
                meta.len()
            ));
        }
        let bytes = std::fs::read(&path).map_err(|e| format!("could not read {path}: {e}"))?;
        let (text, lossy) = match String::from_utf8(bytes) {
            Ok(s) => (s, false),
            Err(e) => (String::from_utf8_lossy(e.as_bytes()).into_owned(), true),
        };
        let name = std::path::Path::new(&path)
            .file_name()
            .map_or_else(|| path.clone(), |n| n.to_string_lossy().into_owned());
        let format = core::detect(&text, Some(&name));
        Ok(OpenedFile {
            name,
            text,
            format,
            lossy,
        })
    })
    .await
}

/// Write text to `path` (chosen in the save dialog).
#[tauri::command]
pub async fn fv_save_file(path: String, text: String) -> Result<(), String> {
    blocking(move || {
        std::fs::write(&path, text).map_err(|e| format!("could not write {path}: {e}"))
    })
    .await
}
