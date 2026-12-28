//! Lesen der Einstellungsdatei ohne Geheimnisse (JSON).

use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;

#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    #[error("Aufruf: {0} <einstellungen.json>")]
    Usage(String),
    #[error("Einstellungen {path} nicht lesbar: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("Einstellungen {path} ungültig: {source}")]
    Parse {
        path: PathBuf,
        source: serde_json::Error,
    },
}

/// Liest den Pfad aus dem einzigen Argument des Programms.
pub fn path_from_args() -> Result<PathBuf, SettingsError> {
    let mut args = std::env::args_os();
    let program = args
        .next()
        .map_or_else(|| "service".into(), |p| p.to_string_lossy().into_owned());
    match (args.next(), args.next()) {
        (Some(path), None) => Ok(path.into()),
        _ => Err(SettingsError::Usage(program)),
    }
}

pub fn read<T: DeserializeOwned>(path: &Path) -> Result<T, SettingsError> {
    let text = std::fs::read_to_string(path).map_err(|source| SettingsError::Read {
        path: path.to_owned(),
        source,
    })?;
    serde_json::from_str(&text).map_err(|source| SettingsError::Parse {
        path: path.to_owned(),
        source,
    })
}
