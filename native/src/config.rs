//! Persisted settings.
//!
//! The file lives in `$XDG_CONFIG_HOME/evtx_workbench/config.json` (falling back to
//! `$HOME/.config/evtx_workbench/config.json`), is written atomically and is only
//! readable by the user. A broken file never stops the workbench: it is reported on
//! stderr and treated as "MCP off, no token, no extra evidence roots". The directory
//! is private to the workbench so it cannot collide with the fast viewer's token.

use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};

use crate::identity;

#[derive(Debug, Clone, Default)]
pub struct McpConfig {
    pub mcp_enabled: bool,
    pub mcp_token: String,
    /// Extra evidence roots from the config file. `EVTXWB_EVIDENCE_ROOTS`
    /// overrides this when set; otherwise these come first, then `$HOME` + cwd.
    pub evidence_roots: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct ConfigFile {
    #[serde(default)]
    mcp_enabled: bool,
    #[serde(default)]
    mcp_token: String,
    #[serde(default)]
    evidence_roots: Vec<String>,
}

pub fn config_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join(identity::CONFIG_DIR);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(identity::CONFIG_DIR_FALLBACK);
        }
    }
    PathBuf::from(identity::CONFIG_DIR_CWD)
}

pub fn config_path() -> PathBuf {
    config_dir().join("config.json")
}

/// Reads the config, falling back to the defaults on any problem.
pub fn load() -> McpConfig {
    let path = config_path();
    match fs::read(&path) {
        Ok(bytes) => match serde_json::from_slice::<ConfigFile>(&bytes) {
            Ok(file) => McpConfig {
                mcp_enabled: file.mcp_enabled,
                mcp_token: file.mcp_token.trim().to_string(),
                evidence_roots: file
                    .evidence_roots
                    .into_iter()
                    .map(|root| root.trim().to_string())
                    .filter(|root| !root.is_empty())
                    .collect(),
            },
            Err(e) => {
                eprintln!("evtx_workbench: ignoring invalid {}: {e}", path.display());
                McpConfig::default()
            }
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => McpConfig::default(),
        Err(e) => {
            eprintln!("evtx_workbench: cannot read {}: {e}", path.display());
            McpConfig::default()
        }
    }
}

/// Atomic write: temp file in the same directory, then rename.
pub fn save(cfg: &McpConfig) -> io::Result<()> {
    let dir = config_dir();
    fs::create_dir_all(&dir)?;
    set_mode(&dir, 0o700)?;

    let path = dir.join("config.json");
    let tmp = dir.join("config.json.tmp");
    let body = serde_json::to_vec_pretty(&ConfigFile {
        mcp_enabled: cfg.mcp_enabled,
        mcp_token: cfg.mcp_token.clone(),
        evidence_roots: cfg.evidence_roots.clone(),
    })?;

    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(&body)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, &path)?;
    set_mode(&path, 0o600)?;
    Ok(())
}

fn set_mode(path: &std::path::Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

/// 32 random bytes as a `evtx_` prefixed base64url string (no padding).
///
/// The randomness comes from `uuid` (getrandom), which is already a dependency,
/// so no extra RNG crate is pulled in.
pub fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    bytes[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    format!("evtx_{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// `evtx_...a1b2` — enough to recognise a token without exposing it.
pub fn mask_token(token: &str) -> String {
    if token.is_empty() {
        return String::new();
    }
    if token.len() <= 12 {
        return "…".to_string();
    }
    format!("{}...{}", &token[..5], &token[token.len() - 4..])
}
