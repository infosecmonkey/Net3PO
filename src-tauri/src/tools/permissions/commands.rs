//! Tauri commands for the permissions calculator.

use super::{acl, icacls, mode};

/// Read a mode (octal, `ls -l` or chmod clauses applied to `base`) and explain it.
#[tauri::command]
pub fn perm_mode(
    input: String,
    base: u32,
    is_dir: bool,
    path: String,
) -> Result<mode::ModeInfo, String> {
    let (m, kind) = mode::parse(&input, base, is_dir)?;
    Ok(mode::info(m, kind, is_dir, &path))
}

/// Default modes for a umask.
#[tauri::command]
pub fn perm_umask(input: String) -> Result<mode::UmaskInfo, String> {
    mode::umask(&input)
}

/// Explain `getfacl` output.
#[tauri::command]
pub fn perm_acl(text: String, is_dir: bool) -> Result<acl::Acl, String> {
    acl::parse(&text, is_dir)
}

/// Explain `icacls` output.
#[tauri::command]
pub fn perm_icacls(text: String) -> Result<icacls::Explained, String> {
    icacls::explain(&text)
}
