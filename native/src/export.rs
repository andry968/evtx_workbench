//! Export serialisers: CSV, JSONL and the case manifest.
//!
//! These are analyst-facing files, not an MCP payload, so they keep the log text
//! as recorded. The CSV adds the fields an analyst actually pivots on (`ts` plus
//! the common EventData values), and both event formats can include the raw XML
//! and the notebook entry for the record. The case export is the manifest
//! itself, so annotations, saved searches and pinned links round-trip.

use std::fs;
use std::io::Write;
use std::path::Path;

use serde_json::{json, Map, Value};

use crate::case::{Annotation, CaseManifest};
use crate::model::Event;
use crate::parse;

/// One event plus the evidence it came from and the notebook entry for it.
pub struct ExportRow<'a> {
    pub session_id: &'a str,
    pub label: &'a str,
    pub event: &'a Event,
    pub annotation: Option<&'a Annotation>,
}

#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Re-render the record XML and add it to the output. Can be slow on a
    /// large export because every record is read from its original chunk.
    pub include_xml: bool,
    /// Field separator for CSV. JSONL ignores this.
    pub delimiter: char,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            include_xml: false,
            delimiter: ',',
        }
    }
}

pub const CSV_COLUMNS: [&str; 23] = [
    "session_id",
    "label",
    "event_id",
    "level",
    "time",
    "ts",
    "source",
    "channel",
    "computer",
    "task",
    "record_id",
    "message",
    "user",
    "ip",
    "logon_type",
    "process_name",
    "command_line",
    "notable",
    "starred",
    "tags",
    "note",
    "raw_xml",
    "raw_xml_error",
];

/// Accepts the UI's separator name or the literal separator and returns the
/// character to use. `None` means the caller sent an unsupported value.
pub fn parse_delimiter(value: &str) -> Option<char> {
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "," | "comma" => Some(','),
        ";" | "semicolon" => Some(';'),
        "\\t" | "tab" => Some('\t'),
        "|" | "pipe" => Some('|'),
        _ => None,
    }
}

/// Excel and LibreOffice evaluate a cell that starts with one of these as a
/// formula. Log text is attacker-controlled, so a value like `=HYPERLINK(...)`
/// must reach the CSV as text, not as a live formula. The apostrophe is the
/// spreadsheet convention for "literal text" and is kept by Excel.
fn starts_a_formula(value: &str) -> bool {
    matches!(
        value.chars().next(),
        Some('=' | '+' | '-' | '@' | '\t' | '\r')
    )
}

fn field(out: &mut String, value: &str, delimiter: char) {
    let guarded = starts_a_formula(value).then(|| format!("'{value}"));
    let value = guarded.as_deref().unwrap_or(value);
    let needs_quotes = value.contains(delimiter)
        || value.contains('"')
        || value.contains('\n')
        || value.contains('\r');
    if !needs_quotes {
        out.push_str(value);
        return;
    }
    out.push('"');
    for ch in value.chars() {
        if ch == '"' {
            out.push('"');
        }
        out.push(ch);
    }
    out.push('"');
}

fn event_values(
    row: &ExportRow,
    opts: Options,
    path_of: &dyn Fn(&str) -> Option<std::path::PathBuf>,
) -> Vec<String> {
    let ev = row.event;
    let note = row.annotation;
    let (raw_xml, raw_xml_error) = if opts.include_xml {
        match path_of(row.session_id) {
            Some(path) => match parse::render_record(&path, ev.chunk, ev.rec_no) {
                Ok(xml) => (xml, String::new()),
                Err(e) => (String::new(), e),
            },
            None => (String::new(), "evidence path not available".to_string()),
        }
    } else {
        (String::new(), String::new())
    };
    vec![
        row.session_id.to_string(),
        row.label.to_string(),
        ev.event_id.to_string(),
        ev.level.as_str().to_string(),
        ev.time.clone(),
        ev.ts.map(|ts| ts.to_string()).unwrap_or_default(),
        ev.source.to_string(),
        ev.channel.to_string(),
        ev.computer.to_string(),
        ev.task.to_string(),
        ev.record_id.clone(),
        ev.message.clone(),
        ev.data_get("TargetUserName")
            .or_else(|| ev.data_get("SubjectUserName"))
            .unwrap_or("")
            .to_string(),
        ev.data_get("IpAddress").unwrap_or("").to_string(),
        ev.data_get("LogonType").unwrap_or("").to_string(),
        ev.data_get("NewProcessName")
            .or_else(|| ev.data_get("ProcessName"))
            .unwrap_or("")
            .to_string(),
        ev.data_get("CommandLine").unwrap_or("").to_string(),
        ev.notable.to_string(),
        note.map(|a| a.starred.to_string()).unwrap_or_default(),
        note.map(|a| a.tags.join(";")).unwrap_or_default(),
        note.map(|a| a.note.clone()).unwrap_or_default(),
        raw_xml,
        raw_xml_error,
    ]
}

/// Renders CSV with a BOM, matching the previous viewer export (Excel opens it
/// without guessing the encoding).
pub fn render_csv(rows: &[ExportRow], opts: Options) -> String {
    render_csv_with_paths(rows, opts, &|_| None)
}

pub fn render_csv_with_paths(
    rows: &[ExportRow],
    opts: Options,
    path_of: &dyn Fn(&str) -> Option<std::path::PathBuf>,
) -> String {
    let mut out = String::with_capacity(rows.len() * 220 + 512);
    out.push('\u{feff}');
    for (i, col) in CSV_COLUMNS.iter().enumerate() {
        if i > 0 {
            out.push(opts.delimiter);
        }
        out.push_str(col);
    }
    out.push('\n');

    for row in rows {
        let values = event_values(row, opts, path_of);
        for (i, value) in values.iter().enumerate() {
            if i > 0 {
                out.push(opts.delimiter);
            }
            field(&mut out, value, opts.delimiter);
        }
        out.push('\n');
    }
    out
}

/// One JSON object per line. `data` keeps document order from the record.
pub fn render_jsonl(rows: &[ExportRow], opts: Options) -> String {
    render_jsonl_with_paths(rows, opts, &|_| None)
}

pub fn render_jsonl_with_paths(
    rows: &[ExportRow],
    opts: Options,
    path_of: &dyn Fn(&str) -> Option<std::path::PathBuf>,
) -> String {
    let mut out = String::new();
    for row in rows {
        let ev = row.event;
        let mut data = Map::new();
        for (key, value) in ev.data.iter() {
            data.insert(key.to_string(), Value::String(value.clone()));
        }
        let mut object = json!({
            "session_id": row.session_id,
            "label": row.label,
            "record_id": ev.record_id,
            "event_id": ev.event_id,
            "level": ev.level.as_str(),
            "time": ev.time,
            "ts": ev.ts,
            "source": ev.source.to_string(),
            "channel": ev.channel.to_string(),
            "computer": ev.computer.to_string(),
            "task": ev.task.to_string(),
            "message": ev.message,
            "notable": ev.notable,
            "data": Value::Object(data),
        });
        if let Some(annotation) = row.annotation {
            object["annotation"] = json!({
                "starred": annotation.starred,
                "tags": annotation.tags,
                "note": annotation.note,
            });
        }
        if opts.include_xml {
            match path_of(row.session_id) {
                Some(path) => match parse::render_record(&path, ev.chunk, ev.rec_no) {
                    Ok(xml) => object["raw_xml"] = Value::String(xml),
                    Err(e) => object["raw_xml_error"] = Value::String(e),
                },
                None => {
                    object["raw_xml_error"] =
                        Value::String("evidence path not available".to_string())
                }
            }
        }
        out.push_str(&object.to_string());
        out.push('\n');
    }
    out
}

pub fn render_case_json(manifest: &CaseManifest) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(manifest)
}

/// Creates the parent `0700`, writes a `0600` temp file and renames it into
/// place. The caller is responsible for keeping `path` inside an app-owned
/// directory and for a filename without separators.
pub fn write_private(path: &Path, body: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    set_mode(dir, 0o700)?;
    let tmp = dir.join(format!(".export-{}.tmp", uuid::Uuid::new_v4()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(body)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)?;
    set_mode(path, 0o600)?;
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Event, Level};
    use std::sync::Arc;

    fn event() -> Event {
        Event {
            record_id: "42".to_string(),
            event_id: 4625,
            level: Level::Error,
            time: "2026-01-02 03:04:05".to_string(),
            ts: Some(1_767_323_045),
            source: Arc::from("Microsoft-Windows-Security-Auditing"),
            channel: Arc::from("Security"),
            computer: Arc::from("DC01"),
            task: Arc::from("12544"),
            message: "An account failed to log on, \"quoted\"".to_string(),
            data: Box::new([
                (Arc::from("TargetUserName"), "alice".to_string()),
                (Arc::from("IpAddress"), "10.0.0.9".to_string()),
                (Arc::from("LogonType"), "3".to_string()),
                (Arc::from("ProcessName"), "C:\\Windows\\x.exe".to_string()),
                (Arc::from("CommandLine"), "x.exe -a,b".to_string()),
            ]),
            notable: true,
            search_hay: "".into(),
            user_hay: "".into(),
            ip_hay: "".into(),
            chunk: 0,
            rec_no: 42,
        }
    }

    #[test]
    fn csv_has_ts_event_data_and_quotes_commas() {
        let ev = event();
        let row = ExportRow {
            session_id: "s1",
            label: "DC01",
            event: &ev,
            annotation: None,
        };
        let out = render_csv(&[row], Options::default());
        assert!(out.starts_with('\u{feff}'));
        let header = out.lines().next().unwrap();
        assert!(header.contains("ts"));
        assert!(header.contains("command_line"));
        let line = out.lines().nth(1).unwrap();
        assert!(line.contains("1767323045"));
        assert!(line.contains("\"x.exe -a,b\""));
        assert!(line.contains("\"An account failed to log on, \"\"quoted\"\"\""));
    }

    #[test]
    fn csv_delimiter_is_configurable_and_quoting_follows_it() {
        let ev = event();
        let row = ExportRow {
            session_id: "s1",
            label: "DC01",
            event: &ev,
            annotation: None,
        };
        let out = render_csv(
            &[row],
            Options {
                delimiter: ';',
                ..Options::default()
            },
        );
        let header = out.lines().next().unwrap();
        assert!(header.contains("session_id;label;event_id;"));
        let line = out.lines().nth(1).unwrap();
        assert!(line.contains(";DC01;4625;"));
        // A comma no longer forces quotes, but a quote still does.
        assert!(line.contains("\"An account failed to log on, \"\"quoted\"\"\""));
    }

    #[test]
    fn csv_neutralises_cells_a_spreadsheet_would_evaluate() {
        let mut ev = event();
        ev.message = "=HYPERLINK(\"http://evil.example\")".to_string();
        ev.data = Box::new([
            (Arc::from("TargetUserName"), "@alice".to_string()),
            (Arc::from("CommandLine"), "+cmd /c calc".to_string()),
            (Arc::from("IpAddress"), "-1".to_string()),
        ]);
        let row = ExportRow {
            session_id: "s1",
            label: "DC01",
            event: &ev,
            annotation: None,
        };
        let out = render_csv(&[row], Options::default());
        let line = out.lines().nth(1).unwrap();
        assert!(line.contains("\"'=HYPERLINK"));
        assert!(line.contains("'@alice"));
        assert!(line.contains("'+cmd /c calc"));
        assert!(line.contains("'-1"));

        // Only CSV is neutralised: JSONL is data, not a spreadsheet cell.
        let jsonl = render_jsonl(
            &[ExportRow {
                session_id: "s1",
                label: "DC01",
                event: &ev,
                annotation: None,
            }],
            Options::default(),
        );
        assert!(jsonl.contains("=HYPERLINK(\\\"http://evil.example\\\")"));
        assert!(!jsonl.contains("'=HYPERLINK"));
    }

    #[test]
    fn delimiter_names_round_trip() {
        assert_eq!(parse_delimiter("comma"), Some(','));
        assert_eq!(parse_delimiter(","), Some(','));
        assert_eq!(parse_delimiter("semicolon"), Some(';'));
        assert_eq!(parse_delimiter("tab"), Some('\t'));
        assert_eq!(parse_delimiter("pipe"), Some('|'));
        assert_eq!(parse_delimiter("space"), None);
    }

    #[test]
    fn jsonl_is_one_object_per_event_with_ordered_data() {
        let ev = event();
        let row = ExportRow {
            session_id: "s1",
            label: "DC01",
            event: &ev,
            annotation: None,
        };
        let out = render_jsonl(&[row], Options::default());
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 1);
        let value: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(value["ts"], 1_767_323_045i64);
        assert_eq!(value["data"]["TargetUserName"], "alice");
        assert_eq!(value["data"]["CommandLine"], "x.exe -a,b");
    }

    #[test]
    fn case_json_keeps_pins_and_annotations() {
        let mut manifest = CaseManifest::new("case");
        manifest.annotations.push(Annotation {
            session_id: "s1".to_string(),
            record_id: 42,
            starred: true,
            tags: vec!["t".to_string()],
            note: "n".to_string(),
        });
        manifest.pinned_links.push(crate::case::PinnedLink {
            from: crate::case::RecordRef {
                session_id: "s1".to_string(),
                record_id: 42,
            },
            to: crate::case::RecordRef {
                session_id: "s2".to_string(),
                record_id: 43,
            },
            reason: "same user".to_string(),
        });
        let out = render_case_json(&manifest).unwrap();
        let back: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(back["annotations"][0]["record_id"], 42);
        assert_eq!(back["pinned_links"][0]["reason"], "same user");
    }
}
