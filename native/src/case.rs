//! Case manifest (schema v1), the on-disk store, and the quotas.
//!
//! A case is a **reference** to `.evtx` files. `case.json` records the canonical
//! path and the SHA-256 of every evidence file — never a copy. Deleting a case
//! removes this directory and nothing else: the files at those paths are not
//! ours to touch, and no code here ever opens them for writing.
//!
//! Layout:
//!
//! ```text
//! ~/.local/share/evtx_workbench/cases/<case-uuid>/
//! └── case.json          manifest versi 1, atomic write, 0600, dir 0700
//! ```
//!
//! `meta.json` is deliberately absent for now: parse status lives in the
//! manifest, so there is one source of truth instead of two that can disagree.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::annotation;
use crate::identity;
use crate::sanitize;

pub const SCHEMA_VERSION: u32 = 1;

/// Caps for analyst-written fields. A case JSON is untrusted input (import
/// lands in M4), so every free-text field is both cleaned and bounded.
pub const MAX_TITLE: usize = 200;
pub const MAX_LABEL: usize = 64;
pub const MAX_TIMEZONE: usize = 64;
pub const MAX_ANNOTATIONS: usize = 20_000;
pub const MAX_SAVED_SEARCHES: usize = 500;
pub const MAX_PINNED_LINKS: usize = 5_000;

const MANIFEST: &str = "case.json";

// ---------------------------------------------------------------------------
// Manifest schema v1
// ---------------------------------------------------------------------------

/// Parse state of one evidence entry. `status` is `pending`, `parsing`,
/// `ready`, `error`, `tampered` or `missing`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseState {
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub events: u64,
    #[serde(default)]
    pub errors: u64,
}

impl ParseState {
    pub fn pending() -> Self {
        ParseState {
            status: "pending".to_string(),
            events: 0,
            errors: 0,
        }
    }
}

impl Default for ParseState {
    fn default() -> Self {
        ParseState::pending()
    }
}

/// One evidence file: a reference, plus the hash taken when it was added.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRef {
    /// Doubles as the `session_id` once the evidence is parsed.
    pub id: String,
    pub label: String,
    /// Canonical, absolute, local path.
    pub path: String,
    #[serde(default)]
    pub original_name: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub added_at: i64,
    #[serde(default)]
    pub parse: ParseState,
}

/// A star / note / tag set on one record. `record_id` is a number, as in the
/// schema; the string form is what the HTTP API takes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Annotation {
    pub session_id: String,
    pub record_id: u64,
    #[serde(default)]
    pub starred: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedSearch {
    pub name: String,
    pub filter: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordRef {
    pub session_id: String,
    pub record_id: u64,
}

/// A correlation link the analyst chose to keep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedLink {
    pub from: RecordRef,
    pub to: RecordRef,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct UiState {
    #[serde(default)]
    pub open_tabs: Vec<String>,
    #[serde(default)]
    pub active_tab: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseManifest {
    pub schema_version: u32,
    pub case_id: String,
    pub title: String,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default)]
    pub timezone: String,
    #[serde(default)]
    pub evidence: Vec<EvidenceRef>,
    #[serde(default)]
    pub annotations: Vec<Annotation>,
    #[serde(default)]
    pub saved_searches: Vec<SavedSearch>,
    #[serde(default)]
    pub pinned_links: Vec<PinnedLink>,
    #[serde(default)]
    pub ui_state: UiState,
}

impl CaseManifest {
    pub fn new(title: &str) -> CaseManifest {
        let now = chrono::Utc::now().timestamp();
        CaseManifest {
            schema_version: SCHEMA_VERSION,
            case_id: uuid::Uuid::new_v4().to_string(),
            title: title.to_string(),
            created_at: now,
            updated_at: now,
            timezone: "UTC".to_string(),
            evidence: Vec::new(),
            annotations: Vec::new(),
            saved_searches: Vec::new(),
            pinned_links: Vec::new(),
            ui_state: UiState::default(),
        }
    }

    pub fn evidence(&self, id: &str) -> Option<&EvidenceRef> {
        self.evidence.iter().find(|e| e.id == id)
    }

    fn touch(&mut self) {
        self.updated_at = chrono::Utc::now().timestamp();
    }

    /// Cleans and bounds every analyst-written string. Runs on load as well as
    /// on write, so a hand-edited `case.json` cannot smuggle control characters
    /// or a 100 MB note into the UI or an agent's context.
    pub fn normalize(&mut self) {
        self.title = clip(&sanitize::clean(self.title.trim()), MAX_TITLE);
        if self.title.is_empty() {
            self.title = "Untitled case".to_string();
        }
        self.timezone = clip(&sanitize::clean(self.timezone.trim()), MAX_TIMEZONE);
        if self.timezone.is_empty() {
            self.timezone = "UTC".to_string();
        }
        for ev in &mut self.evidence {
            ev.label = clip(&sanitize::clean(ev.label.trim()), MAX_LABEL);
            if ev.label.is_empty() {
                ev.label = clip(&ev.original_name, MAX_LABEL);
            }
            ev.original_name = clip(&sanitize::clean(&ev.original_name), MAX_LABEL);
            ev.parse.status = clip(&sanitize::clean(ev.parse.status.trim()), 32);
            if ev.parse.status.is_empty() {
                ev.parse.status = "pending".to_string();
            }
        }
        annotation::normalize_all(&mut self.annotations, MAX_ANNOTATIONS);
        self.saved_searches.truncate(MAX_SAVED_SEARCHES);
        for search in &mut self.saved_searches {
            search.name = clip(&sanitize::clean(search.name.trim()), MAX_LABEL);
            search.filter = clip(&sanitize::clean(&search.filter), 2_000);
        }
        self.saved_searches.retain(|s| !s.name.is_empty());
        self.pinned_links.truncate(MAX_PINNED_LINKS);
        for link in &mut self.pinned_links {
            link.reason = clip(&sanitize::clean(&link.reason), 500);
        }
        self.ui_state.open_tabs.truncate(64);
    }
}

/// Truncates to `max` characters without splitting a multi-byte character.
pub fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    text.chars().take(max).collect()
}

/// Cleans and bounds an evidence label. Falls back to `fallback` when the label
/// is empty after cleaning.
pub fn clean_label(label: &str, fallback: &str) -> String {
    let cleaned = clip(&sanitize::clean(label.trim()), MAX_LABEL);
    if cleaned.is_empty() {
        clip(fallback, MAX_LABEL)
    } else {
        cleaned
    }
}

/// Reads a manifest out of JSON, refusing anything it does not understand.
///
/// `schema_version` is mandatory: a case written by a newer build must fail
/// loudly instead of being silently half-read.
pub fn from_value(value: Value) -> Result<CaseManifest, CaseError> {
    let version = value
        .get("schema_version")
        .and_then(Value::as_u64)
        .ok_or_else(|| CaseError::Schema("case.json has no schema_version".to_string()))?;
    if version != u64::from(SCHEMA_VERSION) {
        return Err(CaseError::Schema(format!(
            "unsupported case schema_version {version}; this build reads version {SCHEMA_VERSION}"
        )));
    }
    let mut manifest: CaseManifest = serde_json::from_value(value)
        .map_err(|e| CaseError::Schema(format!("case.json does not match schema v1: {e}")))?;
    if manifest.case_id.trim().is_empty() {
        return Err(CaseError::Schema("case.json has no case_id".to_string()));
    }
    if manifest.schema_version != SCHEMA_VERSION {
        return Err(CaseError::Schema(format!(
            "case.json declares schema_version {}",
            manifest.schema_version
        )));
    }
    manifest.normalize();
    Ok(manifest)
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// What went wrong, at the granularity the HTTP layer needs to pick a status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaseError {
    NotFound(String),
    Invalid(String),
    /// The path resolved outside every configured evidence root.
    OutsideAllowlist {
        path: String,
        roots: Vec<String>,
    },
    TooLarge {
        path: String,
        size: u64,
        cap: u64,
    },
    /// The file changed since it was added. Nothing is repaired automatically.
    Tampered {
        expected: String,
        actual: String,
    },
    /// A quota would be exceeded; nothing was evicted to make room.
    Quota {
        limit: &'static str,
        detail: String,
    },
    Schema(String),
    Io(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    NotFound,
    BadRequest,
    Forbidden,
    TooLarge,
    Conflict,
    Unprocessable,
    Internal,
}

impl CaseError {
    pub fn kind(&self) -> ErrorKind {
        match self {
            CaseError::NotFound(_) => ErrorKind::NotFound,
            CaseError::Invalid(_) => ErrorKind::BadRequest,
            CaseError::OutsideAllowlist { .. } => ErrorKind::Forbidden,
            CaseError::TooLarge { .. } => ErrorKind::TooLarge,
            CaseError::Tampered { .. } => ErrorKind::Conflict,
            CaseError::Quota { .. } => ErrorKind::Conflict,
            CaseError::Schema(_) => ErrorKind::Unprocessable,
            CaseError::Io(_) => ErrorKind::Internal,
        }
    }

    pub fn message(&self) -> String {
        match self {
            CaseError::NotFound(id) => format!("case {id} not found"),
            CaseError::Invalid(msg) => msg.clone(),
            CaseError::OutsideAllowlist { path, roots } => format!(
                "evidence path {path} is outside the allowed roots ({}); \
                 set EVTXWB_EVIDENCE_ROOTS to widen them",
                roots.join(", ")
            ),
            CaseError::TooLarge { path, size, cap } => format!(
                "evidence {path} is {size} bytes, above the {cap} byte limit (EVTXWB_MAX_FILE)"
            ),
            CaseError::Tampered { expected, actual } => format!(
                "TAMPER: evidence sha256 is {actual} but the case recorded {expected}; \
                 the file was not parsed"
            ),
            CaseError::Quota { limit, detail } => {
                format!("quota {limit} exceeded: {detail}")
            }
            CaseError::Schema(msg) => msg.clone(),
            CaseError::Io(msg) => msg.clone(),
        }
    }
}

impl std::fmt::Display for CaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for CaseError {}

impl From<io::Error> for CaseError {
    fn from(e: io::Error) -> Self {
        CaseError::Io(e.to_string())
    }
}

// ---------------------------------------------------------------------------
// Quotas
// ---------------------------------------------------------------------------

/// Hard limits. There is no LRU: when a limit is reached the request is
/// refused with a reason, and nothing is evicted behind the analyst's back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quotas {
    pub max_cases: usize,
    pub max_evidence: usize,
    pub max_file_bytes: u64,
    pub total_bytes: u64,
}

impl Default for Quotas {
    fn default() -> Self {
        Quotas {
            max_cases: 20,
            max_evidence: 8,
            max_file_bytes: 2 * 1024 * 1024 * 1024,
            total_bytes: 20 * 1024 * 1024 * 1024,
        }
    }
}

impl Quotas {
    pub fn from_env() -> Quotas {
        let mut quotas = Quotas::default();
        if let Some(v) = env_number("EVTXWB_MAX_CASES") {
            quotas.max_cases = v.max(1) as usize;
        }
        if let Some(v) = env_number("EVTXWB_MAX_EVIDENCE") {
            quotas.max_evidence = v.max(1) as usize;
        }
        if let Some(v) = env_number("EVTXWB_MAX_FILE") {
            quotas.max_file_bytes = v.max(1);
        }
        if let Some(v) = env_number("EVTXWB_TOTAL_BYTES") {
            quotas.total_bytes = v.max(1);
        }
        quotas
    }
}

fn env_number(name: &str) -> Option<u64> {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

/// Summary row for the Open-case list.
#[derive(Debug, Clone, Serialize)]
pub struct CaseSummary {
    pub case_id: String,
    pub title: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub evidence_count: usize,
    pub evidence_labels: Vec<String>,
    /// Worst parse state across the evidence, for the list's status column.
    pub parse_status: String,
}

/// `~/.local/share/evtx_workbench/cases`, honouring `XDG_DATA_HOME`.
pub fn cases_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("evtx_workbench").join("cases");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(identity::CASE_DIR);
        }
    }
    PathBuf::from(".evtx_workbench_cases")
}

/// A case id is a UUID and nothing else, so it can be joined onto the case root
/// without a traversal check at every call site.
pub fn valid_case_id(id: &str) -> bool {
    match uuid::Uuid::parse_str(id) {
        Ok(parsed) => parsed.to_string() == id,
        Err(_) => false,
    }
}

pub struct CaseStore {
    root: PathBuf,
    quotas: Quotas,
    /// One writer at a time: read-modify-write of `case.json` is not otherwise
    /// atomic between two concurrent requests.
    lock: Mutex<()>,
}

impl CaseStore {
    pub fn new(root: PathBuf, quotas: Quotas) -> CaseStore {
        CaseStore {
            root,
            quotas,
            lock: Mutex::new(()),
        }
    }

    /// Tightens the case root to `0700` once. Called from `main` at startup, so
    /// a root left at the umask default by an earlier build does not stay
    /// group-readable, and so `doctor` reports what the server will enforce.
    pub fn ensure_layout(&self) -> Result<(), CaseError> {
        let _guard = self.lock();
        ensure_root(&self.root)?;
        Ok(())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn quotas(&self) -> &Quotas {
        &self.quotas
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn case_dir(&self, id: &str) -> Result<PathBuf, CaseError> {
        if !valid_case_id(id) {
            return Err(CaseError::Invalid(format!("{id:?} is not a case id")));
        }
        Ok(self.root.join(id))
    }

    /// Creates the case directory and its first manifest. Evidence is added by
    /// the caller, which owns path validation and hashing.
    pub fn create(&self, title: &str) -> Result<CaseManifest, CaseError> {
        let _guard = self.lock();

        let title = clip(&sanitize::clean(title.trim()), MAX_TITLE);
        if title.is_empty() {
            return Err(CaseError::Invalid("case title is required".to_string()));
        }
        ensure_root(&self.root)?;

        let existing = self.count_cases()?;
        if existing >= self.quotas.max_cases {
            return Err(CaseError::Quota {
                limit: "max_cases",
                detail: format!(
                    "{existing} cases already stored, limit {} (EVTXWB_MAX_CASES)",
                    self.quotas.max_cases
                ),
            });
        }
        let used = self.dir_bytes()?;
        if used >= self.quotas.total_bytes {
            return Err(CaseError::Quota {
                limit: "total_bytes",
                detail: format!(
                    "{used} bytes of case storage already used, limit {} (EVTXWB_TOTAL_BYTES)",
                    self.quotas.total_bytes
                ),
            });
        }

        let manifest = CaseManifest::new(&title);
        let dir = self.case_dir(&manifest.case_id)?;
        fs::create_dir_all(&dir)?;
        set_mode(&dir, 0o700)?;
        self.save_locked(&manifest)?;
        Ok(manifest)
    }

    pub fn list(&self) -> Result<Vec<CaseSummary>, CaseError> {
        let entries = match fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut rows = Vec::new();
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if !valid_case_id(&name) {
                continue;
            }
            // A case with an unreadable manifest is skipped here instead of
            // hiding the rest of the list; `load` still reports the problem.
            let Ok(manifest) = self.load(&name) else {
                continue;
            };
            rows.push(CaseSummary {
                case_id: manifest.case_id.clone(),
                title: manifest.title.clone(),
                created_at: manifest.created_at,
                updated_at: manifest.updated_at,
                evidence_count: manifest.evidence.len(),
                evidence_labels: manifest.evidence.iter().map(|e| e.label.clone()).collect(),
                parse_status: worst_parse_status(&manifest),
            });
        }
        rows.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| a.title.cmp(&b.title))
        });
        Ok(rows)
    }

    pub fn load(&self, id: &str) -> Result<CaseManifest, CaseError> {
        let dir = self.case_dir(id)?;
        let path = dir.join(MANIFEST);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(CaseError::NotFound(id.to_string()))
            }
            Err(e) => return Err(e.into()),
        };
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|e| CaseError::Schema(format!("case.json is not valid JSON: {e}")))?;
        let manifest = from_value(value)?;
        if manifest.case_id != id {
            return Err(CaseError::Schema(format!(
                "case.json says case_id {} but the directory is {id}",
                manifest.case_id
            )));
        }
        Ok(manifest)
    }

    pub fn save(&self, manifest: &CaseManifest) -> Result<(), CaseError> {
        let _guard = self.lock();
        self.save_locked(manifest)
    }

    /// Writes an export file inside the case directory (`exports/`, 0700, file
    /// 0600). Keeping exports under the case means deleting the case removes
    /// them, and no caller can point an export at an evidence file.
    pub fn write_export(
        &self,
        id: &str,
        filename: &str,
        body: &[u8],
    ) -> Result<PathBuf, CaseError> {
        let _guard = self.lock();
        // Loading first proves the case exists and is readable.
        let _ = self.load(id)?;
        if filename.is_empty()
            || filename.starts_with('.')
            || !filename
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(CaseError::Invalid(
                "export filename must be a plain file name".to_string(),
            ));
        }
        // `ukuran_baru` for an export is the file's actual size. Checked before
        // the directory or temp file is created, so a refused export leaves no
        // trace behind.
        let used = self.dir_bytes()?;
        let new_size = body.len() as u64;
        if used.saturating_add(new_size) > self.quotas.total_bytes {
            return Err(CaseError::Quota {
                limit: "total_bytes",
                detail: format!(
                    "{used} bytes of case storage used plus a {new_size} byte export exceeds \
                     the {} byte limit (EVTXWB_TOTAL_BYTES)",
                    self.quotas.total_bytes
                ),
            });
        }
        let dir = self.case_dir(id)?.join("exports");
        fs::create_dir_all(&dir)?;
        set_mode(&dir, 0o700)?;
        let path = dir.join(filename);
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
        fs::rename(&tmp, &path)?;
        set_mode(&path, 0o600)?;
        Ok(path)
    }

    /// Imports a case manifest produced by an export. The caller has already
    /// checked evidence paths against the allowlist; this validates the parts
    /// the manifest owns: a UUID id that is free, schema v1, unique evidence
    /// ids, and references that point at evidence in the same manifest.
    pub fn import(&self, mut manifest: CaseManifest) -> Result<CaseManifest, CaseError> {
        let _guard = self.lock();
        if !valid_case_id(&manifest.case_id) {
            return Err(CaseError::Schema(
                "imported case_id is not a UUID".to_string(),
            ));
        }
        if manifest.schema_version != SCHEMA_VERSION {
            return Err(CaseError::Schema(format!(
                "unsupported case schema_version {}",
                manifest.schema_version
            )));
        }
        let dir = self.case_dir(&manifest.case_id)?;
        if dir.join(MANIFEST).exists() {
            return Err(CaseError::Quota {
                limit: "case_id",
                detail: format!(
                    "case {} already exists; import as a copy is not supported",
                    manifest.case_id
                ),
            });
        }
        if manifest.evidence.len() > self.quotas.max_evidence {
            return Err(CaseError::Quota {
                limit: "max_evidence",
                detail: format!(
                    "{} evidence files in the imported case, limit {} (EVTXWB_MAX_EVIDENCE)",
                    manifest.evidence.len(),
                    self.quotas.max_evidence
                ),
            });
        }
        let mut seen = std::collections::HashSet::new();
        for ev in &manifest.evidence {
            if ev.id.trim().is_empty() || !seen.insert(ev.id.clone()) {
                return Err(CaseError::Schema(format!(
                    "imported evidence id {:?} is empty or duplicated",
                    ev.id
                )));
            }
            if !Path::new(&ev.path).is_absolute() {
                return Err(CaseError::Schema(format!(
                    "imported evidence path {:?} is not absolute",
                    ev.path
                )));
            }
        }
        // Pins and annotations must reference evidence of this case. A foreign
        // manifest cannot create a link to an arbitrary session id.
        manifest
            .annotations
            .retain(|a| a.record_id > 0 && manifest.evidence.iter().any(|e| e.id == a.session_id));
        manifest.pinned_links.retain(|link| {
            link.from.record_id > 0
                && link.to.record_id > 0
                && manifest
                    .evidence
                    .iter()
                    .any(|e| e.id == link.from.session_id)
                && manifest.evidence.iter().any(|e| e.id == link.to.session_id)
        });
        manifest
            .ui_state
            .open_tabs
            .retain(|tab| manifest.evidence.iter().any(|e| &e.id == tab));
        if !manifest
            .evidence
            .iter()
            .any(|e| e.id == manifest.ui_state.active_tab)
        {
            manifest.ui_state.active_tab.clear();
        }
        manifest.touch();
        manifest.normalize();
        self.save_locked(&manifest)?;
        Ok(manifest)
    }

    fn save_locked(&self, manifest: &CaseManifest) -> Result<(), CaseError> {
        let body = serde_json::to_vec_pretty(manifest).map_err(|e| CaseError::Io(e.to_string()))?;
        self.save_body_locked(manifest, &body)
    }

    /// Writes an already-serialised manifest. `add_evidence` needs the exact
    /// bytes to measure the quota before anything reaches disk.
    fn save_body_locked(&self, manifest: &CaseManifest, body: &[u8]) -> Result<(), CaseError> {
        let dir = self.case_dir(&manifest.case_id)?;
        fs::create_dir_all(&dir)?;
        set_mode(&dir, 0o700)?;
        write_atomic(&dir.join(MANIFEST), body)?;
        Ok(())
    }

    /// Deletes the case directory — manifest and cache only. Evidence paths in
    /// the manifest are never touched.
    pub fn delete(&self, id: &str) -> Result<(), CaseError> {
        let _guard = self.lock();
        let dir = self.case_dir(id)?;
        if !dir.join(MANIFEST).exists() {
            return Err(CaseError::NotFound(id.to_string()));
        }
        fs::remove_dir_all(&dir)?;
        Ok(())
    }

    /// Adds one evidence reference, enforcing the per-case quota. The caller has
    /// already validated the path and hashed the file.
    pub fn add_evidence(&self, id: &str, ev: EvidenceRef) -> Result<CaseManifest, CaseError> {
        let _guard = self.lock();
        let mut manifest = self.load(id)?;
        if manifest.evidence.len() >= self.quotas.max_evidence {
            return Err(CaseError::Quota {
                limit: "max_evidence",
                detail: format!(
                    "{} evidence files already in this case, limit {} (EVTXWB_MAX_EVIDENCE)",
                    manifest.evidence.len(),
                    self.quotas.max_evidence
                ),
            });
        }
        if manifest.evidence.iter().any(|e| e.id == ev.id) {
            return Err(CaseError::Invalid(format!(
                "evidence {} is already in this case",
                ev.id
            )));
        }
        if manifest.evidence.iter().any(|e| e.path == ev.path) {
            return Err(CaseError::Invalid(format!(
                "{} is already in this case",
                ev.path
            )));
        }
        manifest.evidence.push(ev);
        manifest.touch();
        // `ukuran_baru` for an evidence reference is the manifest's growth:
        // the `.evtx` file itself is never copied into the case.
        let body =
            serde_json::to_vec_pretty(&manifest).map_err(|e| CaseError::Io(e.to_string()))?;
        let manifest_path = self.case_dir(id)?.join(MANIFEST);
        let old_size = fs::metadata(&manifest_path).map(|m| m.len()).unwrap_or(0);
        let growth = (body.len() as u64).saturating_sub(old_size);
        let used = self.dir_bytes()?;
        if used.saturating_add(growth) > self.quotas.total_bytes {
            return Err(CaseError::Quota {
                limit: "total_bytes",
                detail: format!(
                    "{used} bytes of case storage used plus {growth} bytes of manifest growth \
                     exceeds the {} byte limit (EVTXWB_TOTAL_BYTES)",
                    self.quotas.total_bytes
                ),
            });
        }
        self.save_body_locked(&manifest, &body)?;
        Ok(manifest)
    }

    /// Removes the reference only; the file on disk stays where it is.
    pub fn remove_evidence(&self, id: &str, eid: &str) -> Result<CaseManifest, CaseError> {
        let _guard = self.lock();
        let mut manifest = self.load(id)?;
        let before = manifest.evidence.len();
        manifest.evidence.retain(|e| e.id != eid);
        if manifest.evidence.len() == before {
            return Err(CaseError::NotFound(format!("evidence {eid}")));
        }
        manifest.annotations.retain(|a| a.session_id != eid);
        manifest
            .pinned_links
            .retain(|l| l.from.session_id != eid && l.to.session_id != eid);
        manifest.ui_state.open_tabs.retain(|tab| tab != eid);
        if manifest.ui_state.active_tab == eid {
            manifest.ui_state.active_tab.clear();
        }
        manifest.touch();
        self.save_locked(&manifest)?;
        Ok(manifest)
    }

    /// Records the outcome of a parse in the manifest.
    pub fn set_parse(
        &self,
        id: &str,
        eid: &str,
        status: &str,
        events: u64,
        errors: u64,
    ) -> Result<(), CaseError> {
        let _guard = self.lock();
        let mut manifest = self.load(id)?;
        let Some(ev) = manifest.evidence.iter_mut().find(|e| e.id == eid) else {
            return Err(CaseError::NotFound(format!("evidence {eid}")));
        };
        ev.parse = ParseState {
            status: status.to_string(),
            events,
            errors,
        };
        manifest.touch();
        self.save_locked(&manifest)
    }

    /// Stars, tags or annotates one record. An entry that carries nothing is
    /// removed, which is how a star gets cleared.
    pub fn upsert_annotation(
        &self,
        id: &str,
        mut annotation: Annotation,
    ) -> Result<CaseManifest, CaseError> {
        let _guard = self.lock();
        let mut manifest = self.load(id)?;
        if !manifest
            .evidence
            .iter()
            .any(|e| e.id == annotation.session_id)
        {
            return Err(CaseError::NotFound(format!(
                "evidence {} is not in this case",
                annotation.session_id
            )));
        }
        if annotation.record_id == 0 {
            return Err(CaseError::Invalid("record_id must be positive".to_string()));
        }
        annotation::normalize(&mut annotation);
        if !annotation::upsert(&mut manifest.annotations, annotation) {
            return Ok(manifest);
        }
        manifest.annotations.truncate(MAX_ANNOTATIONS);
        manifest.touch();
        self.save_locked(&manifest)?;
        Ok(manifest)
    }

    /// Stores a named query. A name is unique per case; saving it again replaces
    /// the filter instead of appending a second row with the same name.
    pub fn upsert_saved_search(
        &self,
        id: &str,
        name: &str,
        filter: &str,
    ) -> Result<CaseManifest, CaseError> {
        let _guard = self.lock();
        let mut manifest = self.load(id)?;
        let name = clip(&sanitize::clean(name.trim()), MAX_LABEL);
        if name.is_empty() {
            return Err(CaseError::Invalid("saved search needs a name".to_string()));
        }
        let filter = clip(&sanitize::clean(filter.trim()), 2_000);
        if filter.is_empty() {
            return Err(CaseError::Invalid(
                "saved search needs a filter".to_string(),
            ));
        }
        if manifest.saved_searches.len() >= MAX_SAVED_SEARCHES
            && !manifest.saved_searches.iter().any(|s| s.name == name)
        {
            return Err(CaseError::Quota {
                limit: "max_saved_searches",
                detail: format!(
                    "{} saved searches already stored, limit {MAX_SAVED_SEARCHES}",
                    manifest.saved_searches.len()
                ),
            });
        }
        match manifest
            .saved_searches
            .iter_mut()
            .find(|search| search.name == name)
        {
            Some(existing) => {
                if existing.filter == filter {
                    return Ok(manifest);
                }
                existing.filter = filter;
            }
            None => manifest.saved_searches.push(SavedSearch { name, filter }),
        }
        manifest.touch();
        self.save_locked(&manifest)?;
        Ok(manifest)
    }

    /// Deletes one saved search by name.
    pub fn remove_saved_search(&self, id: &str, name: &str) -> Result<CaseManifest, CaseError> {
        let _guard = self.lock();
        let mut manifest = self.load(id)?;
        let before = manifest.saved_searches.len();
        manifest.saved_searches.retain(|search| search.name != name);
        if manifest.saved_searches.len() == before {
            return Err(CaseError::NotFound(format!("saved search {name}")));
        }
        manifest.touch();
        self.save_locked(&manifest)?;
        Ok(manifest)
    }

    /// Keeps one correlation link in the case notebook. Pinning the same pair
    /// again replaces its reason instead of adding a duplicate row.
    pub fn upsert_pinned_link(
        &self,
        id: &str,
        mut link: PinnedLink,
    ) -> Result<CaseManifest, CaseError> {
        let _guard = self.lock();
        let mut manifest = self.load(id)?;
        for reference in [&link.from, &link.to] {
            if manifest.evidence(&reference.session_id).is_none() {
                return Err(CaseError::NotFound(format!(
                    "evidence {} is not in this case",
                    reference.session_id
                )));
            }
            if reference.record_id == 0 {
                return Err(CaseError::Invalid("record_id must be positive".to_string()));
            }
        }
        link.reason = clip(&sanitize::clean(&link.reason), 500);
        if link.reason.trim().is_empty() {
            link.reason = "pinned by analyst".to_string();
        }
        manifest
            .pinned_links
            .retain(|existing| !(existing.from == link.from && existing.to == link.to));
        if manifest.pinned_links.len() >= MAX_PINNED_LINKS {
            return Err(CaseError::Quota {
                limit: "max_pinned_links",
                detail: format!("{MAX_PINNED_LINKS} pins already stored in this case"),
            });
        }
        manifest.pinned_links.push(link);
        manifest.touch();
        self.save_locked(&manifest)?;
        Ok(manifest)
    }

    /// Removes one pinned link by its position in the manifest.
    pub fn remove_pinned_link(&self, id: &str, index: usize) -> Result<CaseManifest, CaseError> {
        let _guard = self.lock();
        let mut manifest = self.load(id)?;
        if index >= manifest.pinned_links.len() {
            return Err(CaseError::NotFound(format!("pinned link {index}")));
        }
        manifest.pinned_links.remove(index);
        manifest.touch();
        self.save_locked(&manifest)?;
        Ok(manifest)
    }

    /// Applies a partial update: title, timezone, ui state and evidence labels.
    pub fn update(&self, id: &str, patch: CasePatch) -> Result<CaseManifest, CaseError> {
        let _guard = self.lock();
        let mut manifest = self.load(id)?;

        if let Some(title) = patch.title {
            let title = clip(&sanitize::clean(title.trim()), MAX_TITLE);
            if title.is_empty() {
                return Err(CaseError::Invalid("case title cannot be empty".to_string()));
            }
            manifest.title = title;
        }
        if let Some(timezone) = patch.timezone {
            let timezone = clip(&sanitize::clean(timezone.trim()), MAX_TIMEZONE);
            if timezone.is_empty() {
                return Err(CaseError::Invalid("timezone cannot be empty".to_string()));
            }
            manifest.timezone = timezone;
        }
        if let Some(ui) = patch.ui_state {
            manifest.ui_state.open_tabs = ui
                .open_tabs
                .into_iter()
                .filter(|tab| manifest.evidence.iter().any(|e| &e.id == tab))
                .take(64)
                .collect();
            manifest.ui_state.active_tab =
                if manifest.evidence.iter().any(|e| e.id == ui.active_tab) {
                    ui.active_tab
                } else {
                    String::new()
                };
        }
        for (eid, label) in patch.labels {
            let Some(ev) = manifest.evidence.iter_mut().find(|e| e.id == eid) else {
                return Err(CaseError::NotFound(format!("evidence {eid}")));
            };
            let label = clip(&sanitize::clean(label.trim()), MAX_LABEL);
            if label.is_empty() {
                return Err(CaseError::Invalid(
                    "evidence label cannot be empty".to_string(),
                ));
            }
            ev.label = label;
        }

        manifest.touch();
        self.save_locked(&manifest)?;
        Ok(manifest)
    }

    fn count_cases(&self) -> Result<usize, CaseError> {
        let entries = match fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        let mut count = 0;
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if valid_case_id(&name) && entry.path().join(MANIFEST).exists() {
                count += 1;
            }
        }
        Ok(count)
    }

    /// Bytes used by the case storage itself (manifests, exports, caches), not
    /// by the evidence. Recursive: `exports/` and `.cache/<evidence>/` are part
    /// of the case's footprint and used to be missed by a one-level walk.
    fn dir_bytes(&self) -> Result<u64, CaseError> {
        let entries = match fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        let mut total = 0u64;
        for entry in entries {
            total = total.saturating_add(tree_bytes(&entry?.path()));
        }
        Ok(total)
    }
}

/// A partial update of the manifest; `None` means "leave as is".
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CasePatch {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub timezone: Option<String>,
    #[serde(default)]
    pub ui_state: Option<UiState>,
    #[serde(default)]
    pub labels: Vec<(String, String)>,
}

fn worst_parse_status(manifest: &CaseManifest) -> String {
    // Worst first: one broken evidence file makes the case's status broken, so
    // the Open-case list never shows a green row over a TAMPER.
    const ORDER: [&str; 6] = [
        "error",
        "tampered",
        "untrusted_path",
        "missing",
        "parsing",
        "pending",
    ];
    let present = |want: &str| manifest.evidence.iter().any(|e| e.parse.status == want);
    for status in ORDER {
        if present(status) {
            return status.to_string();
        }
    }
    if manifest.evidence.is_empty() {
        return "empty".to_string();
    }
    "ready".to_string()
}

/// Sums regular files below `path`. Symlinks are not followed: a link inside a
/// case directory must not make the quota walk another tree.
fn tree_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        total = total.saturating_add(tree_bytes(&entry.path()));
    }
    total
}

fn write_atomic(path: &Path, body: &[u8]) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(".case.json.tmp");
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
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

/// Creates the case root if it is missing and keeps it at `0700`. The parent
/// (`~/.local/share/evtx_workbench`) is not ours to chmod.
fn ensure_root(root: &Path) -> io::Result<()> {
    fs::create_dir_all(root)?;
    set_mode(root, 0o700)
}

fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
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

    fn temp_store(tag: &str) -> (CaseStore, PathBuf) {
        let dir = std::env::temp_dir().join(format!("evtxwb_{tag}_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        (CaseStore::new(dir.clone(), Quotas::default()), dir)
    }

    fn evidence(path: &str) -> EvidenceRef {
        EvidenceRef {
            id: uuid::Uuid::new_v4().to_string(),
            label: "DC01".to_string(),
            path: path.to_string(),
            original_name: "Security.evtx".to_string(),
            sha256: "a".repeat(64),
            size: 1024,
            added_at: 1_760_000_000,
            parse: ParseState::pending(),
        }
    }

    #[test]
    fn a_new_manifest_is_schema_v1_with_the_documented_defaults() {
        let manifest = CaseManifest::new("INC-2026-0142");
        assert_eq!(manifest.schema_version, 1);
        assert_eq!(manifest.title, "INC-2026-0142");
        assert_eq!(manifest.timezone, "UTC");
        assert!(manifest.evidence.is_empty());
        assert!(manifest.annotations.is_empty());
        assert!(manifest.saved_searches.is_empty());
        assert!(manifest.pinned_links.is_empty());
        assert_eq!(manifest.ui_state, UiState::default());
        assert!(uuid::Uuid::parse_str(&manifest.case_id).is_ok());
    }

    #[test]
    fn round_trip_through_json_keeps_every_field() {
        let mut manifest = CaseManifest::new("Round trip");
        manifest.evidence.push(evidence("/tmp/Security.evtx"));
        manifest.annotations.push(Annotation {
            session_id: manifest.evidence[0].id.clone(),
            record_id: 4625,
            starred: true,
            tags: vec!["lateral-movement".to_string()],
            note: "burst from 10.20.4.11".to_string(),
        });
        manifest.saved_searches.push(SavedSearch {
            name: "4625 burst".to_string(),
            filter: "event_id:4625 -user:svc_backup".to_string(),
        });
        manifest.pinned_links.push(PinnedLink {
            from: RecordRef {
                session_id: manifest.evidence[0].id.clone(),
                record_id: 1,
            },
            to: RecordRef {
                session_id: manifest.evidence[0].id.clone(),
                record_id: 2,
            },
            reason: "user=svc_backup sama, Δ=38s".to_string(),
        });
        manifest.ui_state = UiState {
            open_tabs: vec![manifest.evidence[0].id.clone()],
            active_tab: manifest.evidence[0].id.clone(),
        };

        let json = serde_json::to_string(&manifest).unwrap();
        let back = from_value(serde_json::from_str(&json).unwrap()).unwrap();
        assert_eq!(back, manifest);
    }

    #[test]
    fn an_unknown_or_missing_schema_version_is_refused_with_a_clear_message() {
        let err = from_value(serde_json::json!({ "case_id": "x" })).unwrap_err();
        assert!(
            err.message().contains("schema_version"),
            "{}",
            err.message()
        );

        let err = from_value(serde_json::json!({
            "schema_version": 99,
            "case_id": "x",
        }))
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unprocessable);
        assert!(err.message().contains("unsupported case schema_version 99"));
        assert!(err.message().contains("version 1"));
    }

    #[test]
    fn a_manifest_that_does_not_match_v1_is_refused() {
        let err = from_value(serde_json::json!({
            "schema_version": 1,
            "case_id": "00000000-0000-0000-0000-000000000000",
            "title": "x",
            "created_at": 1,
            "updated_at": 1,
            "evidence": "not a list",
        }))
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unprocessable);
        assert!(err.message().contains("schema v1"));
    }

    #[test]
    fn normalize_cleans_and_bounds_analyst_written_fields() {
        let mut manifest = CaseManifest::new("  Title with\u{1b}[31m escapes  ");
        manifest.timezone = "  ".to_string();
        manifest.evidence.push(EvidenceRef {
            label: "  ".to_string(),
            ..evidence("/tmp/x.evtx")
        });
        manifest.annotations.push(Annotation {
            session_id: manifest.evidence[0].id.clone(),
            record_id: 5,
            note: "line\u{0}break\u{200b}".to_string(),
            tags: vec!["  tag\u{1b}]0;x\u{7} ".to_string()],
            starred: false,
        });
        manifest.saved_searches.push(SavedSearch {
            name: "  ".to_string(),
            filter: "event_id:4625".to_string(),
        });
        manifest.normalize();

        assert_eq!(manifest.title, "Title with escapes");
        assert_eq!(manifest.timezone, "UTC");
        assert_eq!(manifest.evidence[0].label, "Security.evtx");
        assert_eq!(manifest.annotations[0].note, "linebreak");
        assert_eq!(manifest.annotations[0].tags, vec!["tag".to_string()]);
        // A saved search without a name cannot be addressed, so it is dropped.
        assert!(manifest.saved_searches.is_empty());
    }

    #[test]
    fn clip_never_splits_a_character() {
        assert_eq!(clip("日本語", 2), "日本");
        assert_eq!(clip("abc", 10), "abc");
        assert_eq!(clip("abc", 0), "");
    }

    #[test]
    fn only_uuid_shaped_ids_are_accepted() {
        let id = uuid::Uuid::new_v4().to_string();
        assert!(valid_case_id(&id));
        assert!(!valid_case_id("../etc"));
        assert!(!valid_case_id("not-a-uuid"));
        assert!(!valid_case_id(""));
        // An uppercase form is not the form this build writes.
        assert!(!valid_case_id(&id.to_uppercase()));
    }

    #[test]
    fn create_list_load_update_delete_round_trip() {
        let (store, dir) = temp_store("crud");

        let manifest = store.create("INC-1").unwrap();
        assert!(dir.join(&manifest.case_id).join("case.json").exists());

        let listed = store.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].title, "INC-1");
        assert_eq!(listed[0].parse_status, "empty");

        let patch = CasePatch {
            title: Some("INC-1 renamed".to_string()),
            timezone: Some("local Europe/Jakarta".to_string()),
            ..CasePatch::default()
        };
        let updated = store.update(&manifest.case_id, patch).unwrap();
        assert_eq!(updated.title, "INC-1 renamed");
        assert_eq!(updated.timezone, "local Europe/Jakarta");
        assert!(updated.updated_at >= manifest.updated_at);

        store.delete(&manifest.case_id).unwrap();
        assert_eq!(
            store.load(&manifest.case_id).unwrap_err().kind(),
            ErrorKind::NotFound
        );
        assert_eq!(store.list().unwrap().len(), 0);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn evidence_quota_refuses_and_evicts_nothing() {
        let dir = std::env::temp_dir().join(format!("evtxwb_quota_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let store = CaseStore::new(
            dir.clone(),
            Quotas {
                max_evidence: 1,
                ..Quotas::default()
            },
        );
        let manifest = store.create("quota").unwrap();
        let first = evidence("/tmp/a.evtx");
        let first_id = first.id.clone();
        store.add_evidence(&manifest.case_id, first).unwrap();

        let err = store
            .add_evidence(&manifest.case_id, evidence("/tmp/b.evtx"))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Conflict);
        assert!(err.message().contains("max_evidence"));
        assert!(err.message().contains("EVTXWB_MAX_EVIDENCE"));

        // The refused entry changed nothing.
        let after = store.load(&manifest.case_id).unwrap();
        assert_eq!(after.evidence.len(), 1);
        assert_eq!(after.evidence[0].id, first_id);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_same_path_cannot_be_added_twice() {
        let (store, dir) = temp_store("dup");
        let manifest = store.create("dup").unwrap();
        store
            .add_evidence(&manifest.case_id, evidence("/tmp/a.evtx"))
            .unwrap();
        let err = store
            .add_evidence(&manifest.case_id, evidence("/tmp/a.evtx"))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BadRequest);
        assert!(err.message().contains("already in this case"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_case_quota_refuses_a_new_case() {
        let dir = std::env::temp_dir().join(format!("evtxwb_cases_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let store = CaseStore::new(
            dir.clone(),
            Quotas {
                max_cases: 1,
                ..Quotas::default()
            },
        );
        store.create("one").unwrap();
        let err = store.create("two").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Conflict);
        assert!(err.message().contains("max_cases"));
        assert_eq!(store.list().unwrap().len(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn removing_evidence_also_drops_its_annotations_and_pins() {
        let (store, dir) = temp_store("evremove");
        let manifest = store.create("remove").unwrap();
        let first = evidence("/tmp/a.evtx");
        let keep = evidence("/tmp/b.evtx");
        let first_id = first.id.clone();
        let keep_id = keep.id.clone();
        store.add_evidence(&manifest.case_id, first).unwrap();
        store.add_evidence(&manifest.case_id, keep).unwrap();

        store
            .upsert_annotation(
                &manifest.case_id,
                Annotation {
                    session_id: first_id.clone(),
                    record_id: 10,
                    starred: true,
                    ..Default::default()
                },
            )
            .unwrap();

        let after = store.remove_evidence(&manifest.case_id, &first_id).unwrap();
        assert_eq!(after.evidence.len(), 1);
        assert_eq!(after.evidence[0].id, keep_id);
        assert!(after.annotations.is_empty());

        let err = store
            .remove_evidence(&manifest.case_id, &first_id)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_annotation_on_an_unknown_evidence_is_refused() {
        let (store, dir) = temp_store("ann");
        let manifest = store.create("ann").unwrap();
        let err = store
            .upsert_annotation(
                &manifest.case_id,
                Annotation {
                    session_id: uuid::Uuid::new_v4().to_string(),
                    record_id: 1,
                    starred: true,
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);

        let err = store
            .upsert_annotation(
                &manifest.case_id,
                Annotation {
                    session_id: manifest
                        .evidence
                        .first()
                        .map(|e| e.id.clone())
                        .unwrap_or_default(),
                    record_id: 0,
                    starred: true,
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn saved_searches_are_unique_by_name_and_removable() {
        let (store, dir) = temp_store("searches");
        let manifest = store.create("searches").unwrap();

        store
            .upsert_saved_search(&manifest.case_id, "4625 burst", "event_id:4625")
            .unwrap();
        let after = store
            .upsert_saved_search(&manifest.case_id, "4625 burst", "event_id:4625 -user:svc")
            .unwrap();
        assert_eq!(after.saved_searches.len(), 1);
        assert_eq!(after.saved_searches[0].filter, "event_id:4625 -user:svc");

        let err = store
            .upsert_saved_search(&manifest.case_id, "  ", "event_id:1")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BadRequest);

        let after = store
            .remove_saved_search(&manifest.case_id, "4625 burst")
            .unwrap();
        assert!(after.saved_searches.is_empty());
        assert_eq!(
            store
                .remove_saved_search(&manifest.case_id, "4625 burst")
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ui_state_drops_tabs_that_are_not_evidence_of_this_case() {
        let (store, dir) = temp_store("uistate");
        let manifest = store.create("ui").unwrap();
        let ev = evidence("/tmp/a.evtx");
        let ev_id = ev.id.clone();
        store.add_evidence(&manifest.case_id, ev).unwrap();

        let patch = CasePatch {
            ui_state: Some(UiState {
                open_tabs: vec![ev_id.clone(), "ghost".to_string()],
                active_tab: "ghost".to_string(),
            }),
            ..CasePatch::default()
        };
        let after = store.update(&manifest.case_id, patch).unwrap();
        assert_eq!(after.ui_state.open_tabs, vec![ev_id]);
        assert_eq!(after.ui_state.active_tab, "");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_manifest_from_a_different_directory_is_refused() {
        let (store, dir) = temp_store("mismatch");
        let manifest = store.create("mismatch").unwrap();
        let other = uuid::Uuid::new_v4().to_string();
        let other_dir = dir.join(&other);
        fs::create_dir_all(&other_dir).unwrap();
        fs::copy(
            dir.join(&manifest.case_id).join(MANIFEST),
            other_dir.join(MANIFEST),
        )
        .unwrap();
        let err = store.load(&other).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unprocessable);
        assert!(err.message().contains("but the directory is"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn parse_state_is_written_back_into_the_manifest() {
        let (store, dir) = temp_store("parse");
        let manifest = store.create("parse").unwrap();
        let ev = evidence("/tmp/a.evtx");
        let ev_id = ev.id.clone();
        store.add_evidence(&manifest.case_id, ev).unwrap();

        store
            .set_parse(&manifest.case_id, &ev_id, "ready", 195_064, 2)
            .unwrap();
        let after = store.load(&manifest.case_id).unwrap();
        assert_eq!(after.evidence[0].parse.status, "ready");
        assert_eq!(after.evidence[0].parse.events, 195_064);
        assert_eq!(after.evidence[0].parse.errors, 2);

        // One broken evidence file decides the case's status.
        store
            .set_parse(&manifest.case_id, &ev_id, "tampered", 0, 0)
            .unwrap();
        let listed = store.list().unwrap();
        assert_eq!(listed[0].parse_status, "tampered");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_storage_walk_is_recursive() {
        let (store, dir) = temp_store("walk");
        let manifest = store.create("walk").unwrap();
        store
            .write_export(&manifest.case_id, "one.csv", b"hello")
            .unwrap();
        let nested = dir
            .join(&manifest.case_id)
            .join(".cache")
            .join("evidence-1");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("index-v1.bin"), vec![7u8; 4096]).unwrap();

        let manifest_bytes = fs::metadata(dir.join(&manifest.case_id).join(MANIFEST))
            .unwrap()
            .len();
        assert_eq!(
            store.dir_bytes().unwrap(),
            manifest_bytes + 5 + 4096,
            "exports and nested cache files must count"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn adding_evidence_past_the_total_quota_is_refused_and_changes_nothing() {
        let (store, dir) = temp_store("addquota");
        let manifest = store.create("quota").unwrap();
        let used = store.dir_bytes().unwrap();
        let tight = CaseStore::new(
            dir.clone(),
            Quotas {
                total_bytes: used + 1,
                ..Quotas::default()
            },
        );

        let err = tight
            .add_evidence(&manifest.case_id, evidence("/tmp/big.evtx"))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Conflict);
        assert!(err.message().contains("total_bytes"));
        assert!(err.message().contains("EVTXWB_TOTAL_BYTES"));
        assert!(store.load(&manifest.case_id).unwrap().evidence.is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_export_past_the_total_quota_is_refused_before_writing() {
        let (store, dir) = temp_store("exportquota");
        let manifest = store.create("quota").unwrap();
        let used = store.dir_bytes().unwrap();
        let tight = CaseStore::new(
            dir.clone(),
            Quotas {
                total_bytes: used + 16,
                ..Quotas::default()
            },
        );

        let err = tight
            .write_export(&manifest.case_id, "big.csv", &[b'x'; 1024])
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Conflict);
        assert!(err.message().contains("total_bytes"));
        assert!(!dir
            .join(&manifest.case_id)
            .join("exports")
            .join("big.csv")
            .exists());

        // A small export still fits.
        tight
            .write_export(&manifest.case_id, "small.csv", b"ok")
            .unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }
}
