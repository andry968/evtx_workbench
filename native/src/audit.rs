//! Append-only audit log for case writes and evidence handling.
//!
//! One JSON object per line in `$XDG_STATE_HOME/evtx_workbench/audit.jsonl`
//! (or `$HOME/.local/state/evtx_workbench/audit.jsonl`). The file is created
//! `0600` inside a `0700` directory and is only ever appended to. A failure to
//! write an audit line is reported on stderr but never turns a read into an
//! error: the workbench is a local tool, and losing the log must not lose the
//! analyst's case.
//!
//! No log text is copied into the audit entry. Paths, ids, counts and the
//! outcome are enough to reconstruct what happened without carrying another
//! copy of attacker-influenced content.

use std::fs;
use std::io::Write;
use std::path::PathBuf;

use serde::Serialize;

use crate::identity;

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub ts: i64,
    /// Stable verb, e.g. `case.create`, `evidence.add`, `export.write`.
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub case_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    /// `ok`, `rejected`, `tampered`, `missing`, `untrusted_path`, `error`.
    pub result: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuditLog {
    path: PathBuf,
}

impl AuditLog {
    pub fn new(path: PathBuf) -> AuditLog {
        AuditLog { path }
    }

    /// `EVTXWB_AUDIT_LOG` overrides the default; tests point it at a temporary
    /// file so a test run never touches the analyst's real audit log.
    pub fn from_env() -> AuditLog {
        if let Ok(path) = std::env::var("EVTXWB_AUDIT_LOG") {
            if !path.trim().is_empty() {
                return AuditLog::new(PathBuf::from(path));
            }
        }
        AuditLog::new(default_path())
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Appends one line. Errors are printed, not surfaced: audit is best-effort
    /// and must never block a legitimate case operation.
    pub fn record(&self, entry: Entry) {
        if let Err(e) = self.try_record(&entry) {
            eprintln!(
                "evtx_workbench: cannot append audit log {}: {e}",
                self.path.display()
            );
        }
    }

    fn try_record(&self, entry: &Entry) -> std::io::Result<()> {
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
            set_mode(dir, 0o700)?;
        }
        let mut line = serde_json::to_vec(entry)?;
        line.push(b'\n');

        let mut options = fs::OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&self.path)?;
        file.write_all(&line)?;
        file.sync_data()?;
        set_mode(&self.path, 0o600)?;
        Ok(())
    }
}

pub fn default_path() -> PathBuf {
    if let Ok(state) = std::env::var("XDG_STATE_HOME") {
        if !state.trim().is_empty() {
            return PathBuf::from(state)
                .join(identity::CONFIG_DIR)
                .join("audit.jsonl");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home)
                .join(".local/state")
                .join(identity::CONFIG_DIR)
                .join("audit.jsonl");
        }
    }
    PathBuf::from(".evtx_workbench_state").join("audit.jsonl")
}

fn set_mode(path: &std::path::Path, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

/// Small constructor so call sites stay one line.
pub fn entry(action: &str, result: &str) -> Entry {
    Entry {
        ts: chrono::Utc::now().timestamp(),
        action: action.to_string(),
        case_id: None,
        evidence_id: None,
        path: None,
        events: None,
        duration_ms: None,
        result: result.to_string(),
        detail: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_json_object_per_line() {
        let dir = std::env::temp_dir().join(format!("evtxwb_audit_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");
        let log = AuditLog::new(path.clone());
        log.record(entry("case.create", "ok"));
        log.record(entry("case.delete", "rejected"));

        let body = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), 2);
        for line in lines {
            let value: serde_json::Value = serde_json::from_str(line).unwrap();
            assert!(value.get("ts").is_some());
            assert!(value.get("action").is_some());
            assert!(value.get("result").is_some());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
