//! Data/list directory resolution (Go dataDir + list.go cloud dir).
use std::path::PathBuf;

pub const DAEMON_VERSION: &str = "1.6.0";
pub const DEFAULT_DATA_DIR: &str = "/data/adb/modules/nora_adblock/data";

pub fn data_dir() -> PathBuf {
    if let Ok(d) = std::env::var("NORA_ADBLOCK_DIR") {
        if !d.is_empty() {
            return PathBuf::from(d);
        }
    }
    if let Ok(d) = std::env::var("NORA_DATA_DIR") {
        if !d.is_empty() {
            return PathBuf::from(d);
        }
    }
    PathBuf::from(DEFAULT_DATA_DIR)
}

pub fn module_prop_path() -> PathBuf {
    if let Ok(p) = std::env::var("NORA_ADBLOCK_MODULE_PROP") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    PathBuf::from("/data/adb/modules/nora_adblock/module.prop")
}

pub fn module_version() -> String {
    let Ok(b) = std::fs::read(module_prop_path()) else {
        return String::new();
    };
    for line in String::from_utf8_lossy(&b).lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("version=") {
            return v.trim().to_string();
        }
    }
    String::new()
}
