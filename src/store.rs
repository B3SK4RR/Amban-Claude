//! Where beskar keeps its data and its config.
//!
//! The tables live in the fact store (`fact::StoreHandle`); the pre-v2 SQLite file is read only by the
//! one-time cutover in `fact::migrate`, which keeps it as `beskar-legacy.db`.
use std::path::PathBuf;

/// `$BESKAR_HOME`, else `$XDG_DATA_HOME/beskar`, else `~/.local/share/beskar`.
pub fn data_dir() -> PathBuf {
    if let Ok(h) = std::env::var("BESKAR_HOME") {
        return PathBuf::from(h);
    }
    if let Ok(x) = std::env::var("XDG_DATA_HOME") {
        return PathBuf::from(x).join("beskar");
    }
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into())).join(".local/share/beskar")
}

/// `$BESKAR_HOME/config`, else `$XDG_CONFIG_HOME/beskar`, else `~/.config/beskar`.
pub fn config_dir() -> PathBuf {
    if let Ok(h) = std::env::var("BESKAR_HOME") {
        return PathBuf::from(h).join("config");
    }
    if let Ok(x) = std::env::var("XDG_CONFIG_HOME") {
        return PathBuf::from(x).join("beskar");
    }
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into())).join(".config/beskar")
}

/// The fact store, `<data>/beskar.db` (`fact::StoreHandle::default_path`).
pub fn db_path() -> PathBuf {
    data_dir().join("beskar.db")
}
