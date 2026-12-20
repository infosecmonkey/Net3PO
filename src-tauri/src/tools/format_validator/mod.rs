//! Format validator: syntax checks with exact line and column for YAML, JSON
//! (and JSON with comments), TOML, XML, CSV/TSV, INI and .env, plus
//! pretty-print, minify and YAML/JSON/TOML conversion.

pub mod commands;
pub mod core;
mod delimited;
mod ini;
mod json;
mod toml_fmt;
mod xml;
pub(crate) mod yaml;
