//! Product identity for DR EVTX Workbench.
//!
//! These constants keep the fork isolated from the fast viewer (`evtx_viewer`):
//! separate config, case storage, upload directory, port and MCP key. `doctor`
//! verifies that the separation survives cherry-picks from upstream.

pub const PRODUCT: &str = "DR EVTX Workbench";
pub const BINARY: &str = "evtx-workbench";
pub const CONFIG_DIR: &str = "evtx_workbench";
pub const CONFIG_DIR_FALLBACK: &str = ".config/evtx_workbench";
pub const CONFIG_DIR_CWD: &str = ".evtx_workbench";
pub const CASE_DIR: &str = ".local/share/evtx_workbench/cases";
pub const UPLOAD_DIR: &str = "/tmp/evtx_workbench_uploads";
pub const DEFAULT_PORT: u16 = 5001;
pub const MCP_CLIENT_KEY: &str = "evtx-workbench";
pub const MCP_SERVER_NAME: &str = "evtx-workbench";

/// Port of the fast viewer. Workbench must never inherit it by default.
pub const VIEWER_PORT: u16 = 5000;

/// Returns printable lines and whether the identity is still isolated.
pub fn check() -> (Vec<String>, bool) {
    let mut lines = vec![
        format!("product:      {PRODUCT}"),
        format!("binary:       {BINARY}"),
        format!("config dir:   {CONFIG_DIR}"),
        format!("case dir:     {CASE_DIR}"),
        format!("upload dir:   {UPLOAD_DIR}"),
        format!("default port: {DEFAULT_PORT}"),
        format!("MCP key:      {MCP_CLIENT_KEY}"),
    ];
    let mut ok = true;

    let values = [
        CONFIG_DIR,
        CONFIG_DIR_FALLBACK,
        CONFIG_DIR_CWD,
        CASE_DIR,
        UPLOAD_DIR,
        MCP_CLIENT_KEY,
        MCP_SERVER_NAME,
        BINARY,
    ];
    for value in values {
        for collision in ["evtx_viewer", "evtx-viewer", "evtx_uploads"] {
            if value.contains(collision) {
                lines.push(format!("ERROR: {value:?} still contains viewer identifier {collision:?}"));
                ok = false;
            }
        }
    }
    if DEFAULT_PORT == VIEWER_PORT {
        lines.push(format!("ERROR: default port collides with the viewer ({VIEWER_PORT})"));
        ok = false;
    }
    if let Ok(port) = std::env::var("EVTXWB_PORT") {
        if port.trim() == VIEWER_PORT.to_string() {
            lines.push(format!(
                "WARNING: EVTXWB_PORT={port} collides with the fast viewer"
            ));
        }
    }

    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            let dir = std::path::Path::new(&home).join(CASE_DIR);
            #[cfg(unix)]
            if dir.exists() {
                use std::os::unix::fs::PermissionsExt;
                match std::fs::metadata(&dir) {
                    Ok(meta) if meta.permissions().mode() & 0o777 != 0o700 => {
                        lines.push(format!(
                            "ERROR: case dir {} is not 0700",
                            dir.display()
                        ));
                        ok = false;
                    }
                    Ok(_) => lines.push(format!("case dir mode: 0700 ({})", dir.display())),
                    Err(e) => lines.push(format!("ERROR: cannot stat case dir: {e}")),
                }
            } else {
                lines.push("case dir: not created yet (ok)".to_string());
            }
        }
    }

    lines.push(if ok {
        "OK: workbench identity is isolated from evtx_viewer".to_string()
    } else {
        "FAILED: workbench identity collides with evtx_viewer".to_string()
    });
    (lines, ok)
}

/// Print the identity report. Returns false when a collision was found.
pub fn doctor() -> bool {
    let (lines, ok) = check();
    for line in lines {
        println!("{line}");
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_isolated_from_viewer() {
        for value in [
            CONFIG_DIR,
            CONFIG_DIR_FALLBACK,
            CONFIG_DIR_CWD,
            CASE_DIR,
            UPLOAD_DIR,
            MCP_CLIENT_KEY,
            MCP_SERVER_NAME,
            BINARY,
        ] {
            assert!(!value.contains("evtx_viewer"), "{value}");
            assert!(!value.contains("evtx-viewer"), "{value}");
        }
        assert_ne!(DEFAULT_PORT, VIEWER_PORT);
        assert_eq!(DEFAULT_PORT, 5001);
        assert_eq!(MCP_CLIENT_KEY, "evtx-workbench");
    }

    #[test]
    fn doctor_check_is_clean() {
        let (lines, ok) = check();
        assert!(ok, "{lines:?}");
        assert!(lines.iter().any(|line| line.contains("5001")));
    }
}
