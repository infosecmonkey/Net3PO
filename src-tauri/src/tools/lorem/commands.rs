//! Tauri command for the Lorem Ipsum generator.

use super::core::{self, LoremRequest, LoremResult};

/// Generate placeholder text.
#[tauri::command]
pub fn lorem_generate(req: LoremRequest) -> Result<LoremResult, String> {
    core::generate(&req).map_err(|e| e.to_string())
}
