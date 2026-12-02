//! DR EVTX Workbench — a case-based Windows Event Log workbench.
//!
//! Serves the single-page UI and every API endpoint, with parsing and indexing
//! done natively. Identity constants live in `identity` so the fork stays
//! isolated from the fast viewer.
//!
//! There is **no upload endpoint**: evidence is a reference to an `.evtx` file
//! that already exists at a path inside the configured evidence roots. The case
//! store owns manifests only; the files it references are never written to and
//! never deleted.

use evtx_workbench::{
    audit, case, catalog, config, correlation, evidence, export, findings, identity, logon, mcp,
    model, parse, proctree, query,
};

use std::cmp::Ordering;
use std::collections::HashMap;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post, put};
use axum::{Json, Router};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::tower::{
    StreamableHttpServerConfig, StreamableHttpService,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::model::{
    DetailOut, EventsOut, LogonReport, ParseIssue, RowOut, Session, Status, SummaryOut, TopEventId,
};

const PER_PAGE_MAX: usize = 1000;

#[derive(Clone)]
struct AppState {
    sessions: mcp::Sessions,
    root: Arc<PathBuf>,
    mcp: Arc<mcp::McpControl>,
    catalog: &'static catalog::Catalog,
    cases: Arc<case::CaseStore>,
    allowlist: Arc<evidence::Allowlist>,
    audit: Arc<audit::AuditLog>,
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

fn run_parse(session: Arc<Session>) {
    {
        let mut st = session.state.write().unwrap();
        st.phase = "parsing";
    }

    let outcome = parse::parse_file(&session.path, |done, total, records| {
        if let Ok(mut st) = session.state.write() {
            let pct = (done.saturating_mul(100) / total.max(1)) as u8;
            st.percent = Some(pct.min(98));
            st.parsed = records;
        }
    });

    match outcome {
        Ok(out) => {
            let count = out.events.len() as u64;
            {
                let mut st = session.state.write().unwrap();
                st.phase = "indexing";
                st.percent = Some(99);
                st.parsed = count;
            }
            let data = parse::finalize(out.events, out.stats, &session.path);
            let mut st = session.state.write().unwrap();
            st.data = Some(Arc::new(data));
            st.parsed = count;
            st.percent = Some(100);
            st.phase = "done";
            st.status = Status::Done;
        }
        Err(e) => {
            let mut st = session.state.write().unwrap();
            st.status = Status::Error;
            st.phase = "error";
            st.percent = Some(0);
            st.error = e;
        }
    }
}

/// Parses one evidence entry of a case and writes the outcome back into the
/// manifest.
///
/// The hash is checked again here, immediately before the parser opens the
/// file. `open` already checked it, but the file can change in between — this is
/// the TOCTOU gate, and a mismatch refuses to parse rather than parsing bytes
/// that are not the evidence the case recorded.
fn spawn_case_parse(
    store: Arc<case::CaseStore>,
    allowlist: Arc<evidence::Allowlist>,
    case_id: String,
    ev: case::EvidenceRef,
    session: Arc<Session>,
) {
    tokio::task::spawn_blocking(move || {
        let integrity = evidence::verify(&ev.path, &ev.sha256, &allowlist);
        if integrity != evidence::Integrity::Ok {
            {
                let mut st = session.state.write().unwrap();
                st.status = Status::Error;
                st.phase = "error";
                st.percent = Some(0);
                st.error = integrity.detail();
            }
            let _ = store.set_parse(&case_id, &ev.id, integrity.as_str(), 0, 0);
            return;
        }

        run_parse(Arc::clone(&session));

        let (status, events, errors) = {
            let st = session.state.read().unwrap();
            match st.status {
                Status::Done => {
                    let data = st.data.clone();
                    match data {
                        Some(data) => ("ready", data.len() as u64, data.errors),
                        None => ("ready", st.parsed, 0),
                    }
                }
                _ => ("error", 0, 0),
            }
        };
        let _ = store.set_parse(&case_id, &ev.id, status, events, errors);
    });
}

/// Creates the in-memory session for one evidence entry and starts its parse.
fn start_evidence(state: &AppState, case_id: &str, ev: &case::EvidenceRef) {
    let session = Arc::new(Session::with_case(
        PathBuf::from(&ev.path),
        ev.label.clone(),
        case_id.to_string(),
    ));
    state
        .sessions
        .write()
        .unwrap()
        .insert(ev.id.clone(), Arc::clone(&session));
    spawn_case_parse(
        Arc::clone(&state.cases),
        Arc::clone(&state.allowlist),
        case_id.to_string(),
        ev.clone(),
        session,
    );
}

// ---------------------------------------------------------------------------
// Case errors -> HTTP
// ---------------------------------------------------------------------------

/// Case errors carry the reason the UI must show, so the JSON body names both
/// the machine-readable kind and the human message. The allowlist roots and the
/// TAMPER hashes are included where they explain the refusal.
fn case_err(error: case::CaseError) -> Response {
    let status = match error.kind() {
        case::ErrorKind::NotFound => StatusCode::NOT_FOUND,
        case::ErrorKind::BadRequest => StatusCode::BAD_REQUEST,
        case::ErrorKind::Forbidden => StatusCode::FORBIDDEN,
        case::ErrorKind::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        case::ErrorKind::Conflict => StatusCode::CONFLICT,
        case::ErrorKind::Unprocessable => StatusCode::UNPROCESSABLE_ENTITY,
        case::ErrorKind::Internal => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let mut body = json!({ "error": error.message(), "kind": status_name(error.kind()) });
    if let case::CaseError::OutsideAllowlist { roots, .. } = &error {
        body["allowed_roots"] = json!(roots);
    }
    if let case::CaseError::Tampered { expected, actual } = &error {
        body["state"] = json!("TAMPER");
        body["expected_sha256"] = json!(expected);
        body["actual_sha256"] = json!(actual);
    }
    (status, Json(body)).into_response()
}

fn status_name(kind: case::ErrorKind) -> &'static str {
    match kind {
        case::ErrorKind::NotFound => "not_found",
        case::ErrorKind::BadRequest => "invalid",
        case::ErrorKind::Forbidden => "forbidden",
        case::ErrorKind::TooLarge => "too_large",
        case::ErrorKind::Conflict => "conflict",
        case::ErrorKind::Unprocessable => "unprocessable",
        case::ErrorKind::Internal => "internal",
    }
}

fn err(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

// ---------------------------------------------------------------------------
// Case REST API
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct NewCaseBody {
    title: String,
    /// One `.evtx` path; the first evidence of the case.
    path: String,
    #[serde(default)]
    label: String,
}

#[derive(Deserialize)]
struct NewEvidenceBody {
    path: String,
    #[serde(default)]
    label: String,
}

/// Live parse state of one evidence entry, merged over the manifest.
#[derive(Serialize)]
struct EvidenceLive {
    id: String,
    status: String,
    percent: Option<u8>,
    parsed: u64,
    total: usize,
    phase: &'static str,
    error: String,
}

#[derive(Serialize)]
struct CaseOut {
    #[serde(flatten)]
    manifest: case::CaseManifest,
    /// Present when the case is open in this process (sessions are in RAM).
    live: Vec<EvidenceLive>,
    /// Every root evidence may come from, so the UI can explain a rejection.
    allowed_roots: Vec<String>,
}

fn case_out(state: &AppState, manifest: case::CaseManifest) -> CaseOut {
    let live = manifest
        .evidence
        .iter()
        .map(
            |ev| match state.sessions.read().unwrap().get(&ev.id).cloned() {
                Some(session) => {
                    let st = session.state.read().unwrap();
                    EvidenceLive {
                        id: ev.id.clone(),
                        status: match st.status {
                            Status::Parsing => "parsing".to_string(),
                            Status::Done => "ready".to_string(),
                            Status::Error => "error".to_string(),
                        },
                        percent: st.percent,
                        parsed: st.parsed,
                        total: st.data.as_ref().map(|d| d.len()).unwrap_or(0),
                        phase: st.phase,
                        error: st.error.clone(),
                    }
                }
                None => EvidenceLive {
                    id: ev.id.clone(),
                    status: ev.parse.status.clone(),
                    percent: None,
                    parsed: ev.parse.events,
                    total: 0,
                    phase: "idle",
                    error: String::new(),
                },
            },
        )
        .collect();
    CaseOut {
        manifest,
        live,
        allowed_roots: state.allowlist.describe(),
    }
}

/// Every write endpoint shares the `/mcp` Origin rule: a foreign browser page
/// must not be able to create, rename or delete a case on `127.0.0.1:5001`.
/// Requests without `Origin` (curl, the test harness) pass.
fn cross_origin(state: &AppState, headers: &HeaderMap) -> bool {
    !state.mcp.origin_allowed(headers)
}

/// A browser that says it is cross-site must never write, even if it omits
/// `Origin`. Native clients do not send `Sec-Fetch-Site` and are unaffected.
fn cross_site_fetch(headers: &HeaderMap) -> bool {
    headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            let v = v.trim().to_ascii_lowercase();
            v == "cross-site" || v == "same-site"
        })
        .unwrap_or(false)
}

fn write_denied(state: &AppState, headers: &HeaderMap) -> Option<Response> {
    if cross_origin(state, headers) || cross_site_fetch(headers) {
        Some(forbidden_origin())
    } else {
        None
    }
}

fn audit_case(state: &AppState, action: &str, result: &str, manifest: &case::CaseManifest) {
    let mut entry = audit::entry(action, result);
    entry.case_id = Some(manifest.case_id.clone());
    entry.events = Some(manifest.evidence.iter().map(|e| e.parse.events).sum());
    state.audit.record(entry);
}

fn audit_error(state: &AppState, action: &str, error: &case::CaseError) {
    let mut entry = audit::entry(action, "rejected");
    if let case::CaseError::Tampered { .. } = error {
        entry.result = "tampered".to_string();
    }
    entry.detail = Some(error.to_string());
    state.audit.record(entry);
}

/// Validates the path, hashes the file and stores the reference. Blocking work:
/// the caller wraps it in `spawn_blocking`.
fn prepare_evidence(
    raw_path: &str,
    label: &str,
    store: &case::CaseStore,
    allowlist: &evidence::Allowlist,
) -> Result<case::EvidenceRef, case::CaseError> {
    let valid = evidence::validate(raw_path, allowlist, store.quotas().max_file_bytes)?;
    let sha256 = evidence::sha256_file(&valid.path).map_err(|e| {
        case::CaseError::Invalid(format!("cannot hash {}: {e}", valid.path.display()))
    })?;
    let label = if label.trim().is_empty() {
        valid.original_name.clone()
    } else {
        label.to_string()
    };
    Ok(case::EvidenceRef {
        id: uuid::Uuid::new_v4().to_string(),
        label: case::clean_label(&label, &valid.original_name),
        path: valid.path.display().to_string(),
        original_name: valid.original_name,
        sha256,
        size: valid.size,
        added_at: chrono::Utc::now().timestamp(),
        parse: case::ParseState::pending(),
    })
}

async fn create_case(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<NewCaseBody>,
) -> Response {
    if let Some(response) = write_denied(&state, &headers) {
        return response;
    }
    let started = Instant::now();
    let title = body.title;
    let path = body.path;
    let label = body.label;
    let audit_path = path.clone();
    let store = Arc::clone(&state.cases);
    let allowlist = Arc::clone(&state.allowlist);

    let prepared =
        tokio::task::spawn_blocking(move || -> Result<case::CaseManifest, case::CaseError> {
            let ev = prepare_evidence(&path, &label, &store, &allowlist)?;
            let manifest = store.create(&title)?;
            match store.add_evidence(&manifest.case_id, ev) {
                Ok(manifest) => Ok(manifest),
                Err(e) => {
                    // Never leave a half-made case behind: if the evidence could
                    // not be attached, the manifest goes too.
                    let _ = store.delete(&manifest.case_id);
                    Err(e)
                }
            }
        })
        .await;

    let manifest = match prepared {
        Ok(Ok(manifest)) => manifest,
        Ok(Err(e)) => {
            audit_error(&state, "case.create", &e);
            return case_err(e);
        }
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };

    for ev in &manifest.evidence {
        start_evidence(&state, &manifest.case_id, ev);
    }
    let mut entry = audit::entry("case.create", "ok");
    entry.case_id = Some(manifest.case_id.clone());
    entry.path = Some(audit_path);
    entry.events = Some(0);
    entry.duration_ms = Some(started.elapsed().as_millis() as u64);
    state.audit.record(entry);
    (StatusCode::CREATED, Json(case_out(&state, manifest))).into_response()
}

async fn list_cases(State(state): State<AppState>) -> Response {
    match state.cases.list() {
        Ok(rows) => Json(json!({
            "cases": rows,
            "total": rows.len(),
            // Shown on the Welcome screen before a case exists, so the first
            // path a user pastes can be checked against the real roots.
            "allowed_roots": state.allowlist.describe(),
        }))
        .into_response(),
        Err(e) => case_err(e),
    }
}

// ---------------------------------------------------------------------------
// Path browsing (read-only, restricted to the evidence roots)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct BrowseEntry {
    name: String,
    path: String,
    is_dir: bool,
}

/// Directories shown per listing. A folder with more entries than this is cut
/// off rather than paged: the analyst can open a subfolder instead.
const BROWSE_LIMIT: usize = 500;

/// `GET /api/browse?path=<dir>`: the folders and `.evtx` files inside one
/// allowed root. No path returns the roots themselves, which is where the
/// dialog starts. Symlinks that resolve outside the roots are dropped, so the
/// listing cannot describe a folder evidence could never be added from.
async fn browse_path(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let allowlist = Arc::clone(&state.allowlist);
    let requested = params.get("path").cloned().unwrap_or_default();
    match tokio::task::spawn_blocking(move || browse_dir(&allowlist, &requested)).await {
        Ok(Ok(body)) => Json(body).into_response(),
        Ok(Err(message)) => err(StatusCode::BAD_REQUEST, &message),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

fn browse_dir(
    allowlist: &evidence::Allowlist,
    requested: &str,
) -> Result<serde_json::Value, String> {
    let roots = allowlist.roots();
    if roots.is_empty() {
        return Err("no evidence roots are configured".to_string());
    }
    let inside = |path: &std::path::Path| roots.iter().any(|root| path.starts_with(root));

    if requested.trim().is_empty() {
        let entries: Vec<BrowseEntry> = roots
            .iter()
            .map(|root| BrowseEntry {
                name: root.display().to_string(),
                path: root.display().to_string(),
                is_dir: true,
            })
            .collect();
        return Ok(json!({ "path": null, "parent": null, "entries": entries }));
    }

    let expanded = evidence::expand_tilde(requested);
    let dir = std::fs::canonicalize(&expanded).map_err(|e| format!("{expanded}: {e}"))?;
    if !dir.is_dir() {
        return Err(format!("{}: not a directory", dir.display()));
    }
    if !inside(&dir) {
        return Err(format!("{}: outside the evidence roots", dir.display()));
    }

    let mut dirs: Vec<BrowseEntry> = Vec::new();
    let mut files: Vec<BrowseEntry> = Vec::new();
    let read = std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in read.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        let canonical = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if !inside(&canonical) {
            continue;
        }
        let is_evtx = path
            .extension()
            .and_then(|ext| ext.to_str())
            .map(|ext| ext.eq_ignore_ascii_case("evtx"))
            .unwrap_or(false);
        let entry = BrowseEntry {
            name,
            path: canonical.display().to_string(),
            is_dir: meta.is_dir(),
        };
        if meta.is_dir() {
            dirs.push(entry);
        } else if meta.is_file() && is_evtx {
            files.push(entry);
        }
    }
    dirs.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    files.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    dirs.extend(files);
    dirs.truncate(BROWSE_LIMIT);

    let parent = dir
        .parent()
        .filter(|p| inside(p))
        .map(|p| p.display().to_string());
    Ok(json!({
        "path": dir.display().to_string(),
        "parent": parent,
        "entries": dirs,
    }))
}

async fn get_case(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match state.cases.load(&id) {
        Ok(manifest) => Json(case_out(&state, manifest)).into_response(),
        Err(e) => case_err(e),
    }
}

async fn update_case(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(patch): Json<case::CasePatch>,
) -> Response {
    if let Some(response) = write_denied(&state, &headers) {
        return response;
    }
    match state.cases.update(&id, patch) {
        Ok(manifest) => {
            // A rename must reach the live session too, or `list_sessions` over
            // MCP would keep showing the old label until the case is reopened.
            let sessions = state.sessions.read().unwrap();
            for ev in &manifest.evidence {
                if let Some(session) = sessions.get(&ev.id) {
                    session.set_label(&ev.label);
                }
            }
            drop(sessions);
            audit_case(&state, "case.update", "ok", &manifest);
            Json(case_out(&state, manifest)).into_response()
        }
        Err(e) => {
            audit_error(&state, "case.update", &e);
            case_err(e)
        }
    }
}

/// Deletes the case directory and drops its sessions. The evidence files at the
/// referenced paths are not touched — that is enforced here, not only in the UI.
async fn delete_case(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Some(response) = write_denied(&state, &headers) {
        return response;
    }
    let manifest = match state.cases.load(&id) {
        Ok(manifest) => manifest,
        Err(e) => {
            audit_error(&state, "case.delete", &e);
            return case_err(e);
        }
    };
    if let Err(e) = state.cases.delete(&id) {
        audit_error(&state, "case.delete", &e);
        return case_err(e);
    }
    let mut sessions = state.sessions.write().unwrap();
    for ev in &manifest.evidence {
        sessions.remove(&ev.id);
    }
    drop(sessions);
    audit_case(&state, "case.delete", "ok", &manifest);
    Json(json!({
        "deleted": id,
        "evidence_files_deleted": 0,
        "evidence_paths_kept": manifest.evidence.iter().map(|e| e.path.clone()).collect::<Vec<_>>(),
    }))
    .into_response()
}

/// Opens a case: verifies every evidence hash, updates the manifest status, and
/// parses whatever is not already loaded in this process.
async fn open_case(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Some(response) = write_denied(&state, &headers) {
        return response;
    }
    let started = Instant::now();
    let manifest = match state.cases.load(&id) {
        Ok(manifest) => manifest,
        Err(e) => return case_err(e),
    };

    let store = Arc::clone(&state.cases);
    let allowlist = Arc::clone(&state.allowlist);
    let checks: Vec<(case::EvidenceRef, evidence::Integrity)> = {
        let entries = manifest.evidence.clone();
        let store = Arc::clone(&store);
        let allowlist = Arc::clone(&allowlist);
        let case_id = id.clone();
        match tokio::task::spawn_blocking(move || {
            entries
                .into_iter()
                .map(|ev| {
                    let integrity = evidence::verify(&ev.path, &ev.sha256, &allowlist);
                    // A verified entry keeps its recorded counts; anything else
                    // is rewritten to the failure state so the manifest never
                    // claims a parse of bytes that are no longer there.
                    let (events, errors) = if integrity == evidence::Integrity::Ok {
                        (ev.parse.events, ev.parse.errors)
                    } else {
                        (0, 0)
                    };
                    let _ = store.set_parse(&case_id, &ev.id, integrity.as_str(), events, errors);
                    (ev, integrity)
                })
                .collect::<Vec<_>>()
        })
        .await
        {
            Ok(checks) => checks,
            Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
        }
    };

    for (ev, integrity) in checks {
        if integrity != evidence::Integrity::Ok {
            // Drop a stale session: it would serve bytes the hash no longer
            // matches. The status stays in the manifest so the UI can explain.
            state.sessions.write().unwrap().remove(&ev.id);
            let mut entry = audit::entry("evidence.verify", integrity.as_str());
            entry.case_id = Some(id.clone());
            entry.evidence_id = Some(ev.id.clone());
            entry.path = Some(ev.path.clone());
            entry.detail = Some(integrity.detail());
            state.audit.record(entry);
            continue;
        }
        let already_loaded = state
            .sessions
            .read()
            .unwrap()
            .get(&ev.id)
            .map(|s| s.state.read().unwrap().status == Status::Done)
            .unwrap_or(false);
        if already_loaded {
            continue;
        }
        start_evidence(&state, &id, &ev);
    }

    match state.cases.load(&id) {
        Ok(manifest) => {
            let mut entry = audit::entry("case.open", "ok");
            entry.case_id = Some(manifest.case_id.clone());
            entry.events = Some(manifest.evidence.iter().map(|e| e.parse.events).sum());
            entry.duration_ms = Some(started.elapsed().as_millis() as u64);
            state.audit.record(entry);
            Json(case_out(&state, manifest)).into_response()
        }
        Err(e) => case_err(e),
    }
}

/// Closes the case in this process: sessions go away, the manifest stays.
async fn close_case(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Some(response) = write_denied(&state, &headers) {
        return response;
    }
    let manifest = match state.cases.load(&id) {
        Ok(manifest) => manifest,
        Err(e) => return case_err(e),
    };
    let mut sessions = state.sessions.write().unwrap();
    for ev in &manifest.evidence {
        sessions.remove(&ev.id);
    }
    drop(sessions);
    audit_case(&state, "case.close", "ok", &manifest);
    Json(json!({ "closed": id, "evidence_count": manifest.evidence.len() })).into_response()
}

async fn add_evidence(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<NewEvidenceBody>,
) -> Response {
    if let Some(response) = write_denied(&state, &headers) {
        return response;
    }
    let started = Instant::now();
    if let Err(e) = state.cases.load(&id) {
        return case_err(e);
    }

    let store = Arc::clone(&state.cases);
    let allowlist = Arc::clone(&state.allowlist);
    let case_id = id.clone();
    let audit_path = body.path.clone();
    let prepared = tokio::task::spawn_blocking(move || {
        let ev = prepare_evidence(&body.path, &body.label, &store, &allowlist)?;
        store.add_evidence(&case_id, ev)
    })
    .await;

    let manifest = match prepared {
        Ok(Ok(manifest)) => manifest,
        Ok(Err(e)) => {
            let mut entry = audit::entry("evidence.add", "rejected");
            entry.case_id = Some(id);
            entry.path = Some(audit_path);
            entry.detail = Some(e.to_string());
            state.audit.record(entry);
            return case_err(e);
        }
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    if let Some(ev) = manifest.evidence.last() {
        start_evidence(&state, &id, ev);
        let mut entry = audit::entry("evidence.add", "ok");
        entry.case_id = Some(id.clone());
        entry.evidence_id = Some(ev.id.clone());
        entry.path = Some(ev.path.clone());
        entry.events = Some(0);
        entry.duration_ms = Some(started.elapsed().as_millis() as u64);
        state.audit.record(entry);
    }
    (StatusCode::CREATED, Json(case_out(&state, manifest))).into_response()
}

/// Removes the reference and its session. The file at `path` stays.
async fn remove_evidence(
    State(state): State<AppState>,
    Path((id, eid)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if let Some(response) = write_denied(&state, &headers) {
        return response;
    }
    let manifest = match state.cases.load(&id) {
        Ok(manifest) => manifest,
        Err(e) => return case_err(e),
    };
    let Some(ev) = manifest.evidence(&eid).cloned() else {
        return err(StatusCode::NOT_FOUND, "evidence not found in this case");
    };
    match state.cases.remove_evidence(&id, &eid) {
        Ok(manifest) => {
            state.sessions.write().unwrap().remove(&eid);
            let mut entry = audit::entry("evidence.remove", "ok");
            entry.case_id = Some(id.clone());
            entry.evidence_id = Some(eid.clone());
            entry.path = Some(ev.path.clone());
            state.audit.record(entry);
            Json(json!({
                "removed": eid,
                "file_deleted": false,
                "path_kept": ev.path,
                "case": case_out(&state, manifest),
            }))
            .into_response()
        }
        Err(e) => {
            audit_error(&state, "evidence.remove", &e);
            case_err(e)
        }
    }
}

// ---------------------------------------------------------------------------
// Case-wide reads: merged events and merged overview across every ready
// evidence file. Read-only GETs, like the per-session ones above.
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct CaseSessionCount {
    id: String,
    label: String,
    status: String,
    /// Events in this evidence that matched the filters.
    total: usize,
}

/// One merged row. Carries the evidence it came from, so every row can be
/// traced back to the manifest (and the tab it belongs to).
#[derive(Serialize)]
struct MergedRow {
    session_id: String,
    label: String,
    record_id: String,
    event_id: u32,
    level: &'static str,
    time: String,
    ts: Option<i64>,
    source: String,
    channel: String,
    computer: String,
    task: String,
    message: String,
    notable: bool,
}

#[derive(Serialize)]
struct MergedEventsOut {
    total: usize,
    page: usize,
    per_page: usize,
    pages: usize,
    events: Vec<MergedRow>,
    sessions: Vec<CaseSessionCount>,
}

#[derive(Serialize)]
struct CaseOverviewOut {
    total: usize,
    errors: u64,
    level_counts: serde_json::Map<String, serde_json::Value>,
    timeline: model::Timeline,
    sessions: Vec<CaseSessionCount>,
}

/// One entry per evidence reference: the `SessionData` when it is parsed in this
/// process, and the status text the UI shows otherwise.
fn case_evidence(
    state: &AppState,
    manifest: &case::CaseManifest,
) -> Vec<(case::EvidenceRef, Option<Arc<model::SessionData>>, String)> {
    let sessions = state.sessions.read().unwrap();
    manifest
        .evidence
        .iter()
        .map(|ev| match sessions.get(&ev.id) {
            Some(session) => {
                let st = session.state.read().unwrap();
                let status = match st.status {
                    Status::Parsing => "parsing",
                    Status::Done => "ready",
                    Status::Error => "error",
                };
                (ev.clone(), st.data.clone(), status.to_string())
            }
            None => (ev.clone(), None, ev.parse.status.clone()),
        })
        .collect()
}

/// Merges per-evidence timelines into one histogram. Buckets are chosen so the
/// result stays near the documented ~120-bucket budget.
fn merge_timelines(datas: &[Arc<model::SessionData>]) -> model::Timeline {
    let mut start = i64::MAX;
    let mut end = i64::MIN;
    for data in datas {
        for event in &data.events {
            if let Some(ts) = event.ts {
                start = start.min(ts);
                end = end.max(ts);
            }
        }
    }
    if start > end {
        return model::Timeline {
            bucket: 300,
            start: 0,
            end: 0,
            buckets: Vec::new(),
        };
    }

    let span = (end - start).max(1);
    let mut bucket = 300i64;
    if span / bucket > 120 {
        bucket = ((span + 119) / 120).max(1);
    }
    let count = ((end - start) / bucket + 1) as usize;
    let mut buckets = vec![model::Bucket::default(); count];
    for (i, b) in buckets.iter_mut().enumerate() {
        b.t = start + i as i64 * bucket;
    }
    for data in datas {
        for event in &data.events {
            let Some(ts) = event.ts else { continue };
            let idx = (((ts - start) / bucket) as usize).min(count - 1);
            let b = &mut buckets[idx];
            b.total += 1;
            match event.level {
                model::Level::Critical => b.crit += 1,
                model::Level::Error => b.err += 1,
                model::Level::Warning => b.warn += 1,
                model::Level::Information => b.info += 1,
                model::Level::Verbose => b.verb += 1,
            }
        }
    }
    model::Timeline {
        bucket,
        start,
        end,
        buckets,
    }
}

/// Events from every ready evidence of the case, merged in time order. Every
/// row names its `session_id` and evidence label.
async fn case_events(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let manifest = match state.cases.load(&id) {
        Ok(manifest) => manifest,
        Err(e) => return case_err(e),
    };
    let prepared = case_evidence(&state, &manifest);
    let mut page = int_param(&params, "page", 1, 1, 1_000_000);
    let per_page = int_param(&params, "per_page", 100, 1, PER_PAGE_MAX);

    let mut merged: Vec<(usize, u32)> = Vec::new();
    let mut sessions = Vec::new();
    for (si, (ev, data, status)) in prepared.iter().enumerate() {
        let mut matched = 0;
        if let Some(data) = data {
            let idxs = query::filter_events(data, &params);
            matched = idxs.len();
            merged.extend(idxs.iter().map(|&i| (si, i)));
        }
        sessions.push(CaseSessionCount {
            id: ev.id.clone(),
            label: ev.label.clone(),
            status: status.clone(),
            total: matched,
        });
    }

    let sort = query::sort_spec(&params);
    match sort.key {
        Some("level") => {
            merged.sort_by(|a, b| {
                let la = prepared[a.0].1.as_ref().unwrap().events[a.1 as usize]
                    .level
                    .order();
                let lb = prepared[b.0].1.as_ref().unwrap().events[b.1 as usize]
                    .level
                    .order();
                la.cmp(&lb).then(a.0.cmp(&b.0)).then(a.1.cmp(&b.1))
            });
            if sort.descending {
                merged.reverse();
            }
        }
        _ => {
            merged.sort_by(|a, b| {
                let ta = prepared[a.0].1.as_ref().unwrap().events[a.1 as usize].ts;
                let tb = prepared[b.0].1.as_ref().unwrap().events[b.1 as usize].ts;
                match (ta, tb) {
                    (Some(x), Some(y)) => x.cmp(&y),
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (None, None) => Ordering::Equal,
                }
                .then(a.0.cmp(&b.0))
                .then(a.1.cmp(&b.1))
            });
            if sort.descending {
                merged.reverse();
            }
        }
    }

    let total = merged.len();
    if let Some(focus) = params
        .get("focus_record")
        .and_then(|v| v.parse::<u64>().ok())
    {
        let focus_session = params.get("focus_session").map(String::as_str);
        if let Some(pos) = merged.iter().position(|&(si, i)| {
            let event = &prepared[si].1.as_ref().unwrap().events[i as usize];
            event.record_id.parse::<u64>().ok() == Some(focus)
                && focus_session.map_or(true, |sid| prepared[si].0.id == sid)
        }) {
            page = pos / per_page + 1;
        }
    }
    let start = (page - 1).saturating_mul(per_page);
    let end = (start + per_page).min(total);
    let events = if start >= total {
        Vec::new()
    } else {
        merged[start..end]
            .iter()
            .map(|&(si, i)| {
                let (ev, data, _) = &prepared[si];
                let event = &data.as_ref().unwrap().events[i as usize];
                MergedRow {
                    session_id: ev.id.clone(),
                    label: ev.label.clone(),
                    record_id: event.record_id.clone(),
                    event_id: event.event_id,
                    level: event.level.as_str(),
                    time: event.time.clone(),
                    ts: event.ts,
                    source: event.source.to_string(),
                    channel: event.channel.to_string(),
                    computer: event.computer.to_string(),
                    task: event.task.to_string(),
                    message: event.message.clone(),
                    notable: event.notable,
                }
            })
            .collect()
    };

    Json(MergedEventsOut {
        total,
        page,
        per_page,
        pages: total.div_ceil(per_page.max(1)),
        events,
        sessions,
    })
    .into_response()
}

/// Totals, level breakdown and one merged timeline for the whole case.
async fn case_overview(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let manifest = match state.cases.load(&id) {
        Ok(manifest) => manifest,
        Err(e) => return case_err(e),
    };
    let prepared = case_evidence(&state, &manifest);
    let datas: Vec<Arc<model::SessionData>> = prepared
        .iter()
        .filter_map(|(_, data, _)| data.clone())
        .collect();

    let mut total = 0usize;
    let mut errors = 0u64;
    let mut counts: [u64; 5] = [0; 5];
    for data in &datas {
        total += data.len();
        errors += data.errors;
        for (level, count) in &data.level_counts {
            for (slot, name) in
                counts
                    .iter_mut()
                    .zip(["Critical", "Error", "Warning", "Information", "Verbose"])
            {
                if level == name {
                    *slot += count;
                }
            }
        }
    }

    let mut level_counts = serde_json::Map::new();
    for (name, count) in ["Critical", "Error", "Warning", "Information", "Verbose"]
        .iter()
        .zip(counts)
    {
        level_counts.insert((*name).to_string(), json!(count));
    }

    let sessions = prepared
        .iter()
        .map(|(ev, data, status)| CaseSessionCount {
            id: ev.id.clone(),
            label: ev.label.clone(),
            status: status.clone(),
            total: data.as_ref().map(|d| d.len()).unwrap_or(0),
        })
        .collect();

    Json(CaseOverviewOut {
        total,
        errors,
        level_counts,
        timeline: merge_timelines(&datas),
        sessions,
    })
    .into_response()
}

// ---------------------------------------------------------------------------
// Findings, process tree, case flow and pinned links
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct SessionFindingsOut {
    session_id: String,
    rules_version: String,
    rules_are_complete: bool,
    available_rules: Vec<String>,
    findings: Vec<findings::Finding>,
}

/// One evidence's findings from the shared evaluator. The UI calls exactly the
/// same function as the MCP `find_findings` tool, so the two can never disagree.
async fn findings_for_session(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let session = match ready(&state, &id) {
        Ok(session) => session,
        Err(response) => return response,
    };
    let Some(data) = session.ready() else {
        return err(StatusCode::NOT_FOUND, "Not ready");
    };
    let rules = findings::RuleSet::bundled();
    Json(SessionFindingsOut {
        session_id: id,
        rules_version: rules.version().to_string(),
        rules_are_complete: false,
        available_rules: rules.rule_ids().iter().map(|id| id.to_string()).collect(),
        findings: findings::evaluate(&data.events, None, None),
    })
    .into_response()
}

#[derive(Serialize)]
struct CaseFinding {
    session_id: String,
    label: String,
    #[serde(flatten)]
    finding: findings::Finding,
}

#[derive(Serialize)]
struct CaseFindingsOut {
    rules_version: String,
    rules_are_complete: bool,
    total: usize,
    truncated: bool,
    sessions: Vec<CaseSessionCount>,
    findings: Vec<CaseFinding>,
}

/// Findings from every ready evidence, highest priority first, each tagged with
/// the evidence it came from.
async fn case_findings(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let manifest = match state.cases.load(&id) {
        Ok(manifest) => manifest,
        Err(e) => return case_err(e),
    };
    let prepared = case_evidence(&state, &manifest);
    let rules = findings::RuleSet::bundled();
    let mut rows: Vec<CaseFinding> = Vec::new();
    let mut sessions = Vec::new();
    for (ev, data, status) in &prepared {
        let findings_here = match data {
            Some(data) => findings::evaluate(&data.events, None, None),
            None => Vec::new(),
        };
        for finding in findings_here {
            rows.push(CaseFinding {
                session_id: ev.id.clone(),
                label: ev.label.clone(),
                finding,
            });
        }
        sessions.push(CaseSessionCount {
            id: ev.id.clone(),
            label: ev.label.clone(),
            status: status.clone(),
            total: data.as_ref().map(|d| d.len()).unwrap_or(0),
        });
    }
    let total = rows.len();
    rows.sort_by(|a, b| {
        b.finding
            .priority
            .cmp(&a.finding.priority)
            .then_with(|| b.finding.count.cmp(&a.finding.count))
            .then_with(|| {
                a.finding
                    .first_ts
                    .unwrap_or(0)
                    .cmp(&b.finding.first_ts.unwrap_or(0))
            })
    });
    rows.truncate(findings::MAX_FINDINGS);

    Json(CaseFindingsOut {
        rules_version: rules.version().to_string(),
        rules_are_complete: false,
        total,
        truncated: total > rows.len(),
        sessions,
        findings: rows,
    })
    .into_response()
}

async fn process_tree(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let session = match ready(&state, &id) {
        Ok(session) => session,
        Err(response) => return response,
    };
    let Some(data) = session.ready() else {
        return err(StatusCode::NOT_FOUND, "Not ready");
    };
    Json(proctree::build(&data.events)).into_response()
}

#[derive(Deserialize)]
struct CorrelateBody {
    #[serde(default)]
    window_seconds: Option<i64>,
    #[serde(default)]
    keys: Vec<String>,
    #[serde(default)]
    session_ids: Vec<String>,
}

#[derive(Serialize)]
struct CorrelateOut {
    case_id: String,
    window_seconds: i64,
    keys: Vec<String>,
    /// Always true: a link is a candidate, never a proven cause.
    hypothesis: bool,
    total: usize,
    truncated: bool,
    links: Vec<correlation::Link>,
    sessions: Vec<CaseSessionCount>,
}

/// Joins records from different evidence on shared values inside a window.
async fn case_correlate(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<CorrelateBody>,
) -> Response {
    if let Some(response) = write_denied(&state, &headers) {
        return response;
    }
    let manifest = match state.cases.load(&id) {
        Ok(manifest) => manifest,
        Err(e) => return case_err(e),
    };
    let prepared = case_evidence(&state, &manifest);
    let window_seconds = body
        .window_seconds
        .unwrap_or(correlation::DEFAULT_WINDOW_SECONDS)
        .clamp(1, correlation::MAX_WINDOW_SECONDS);
    let keys: Vec<String> = if body.keys.is_empty() {
        correlation::DEFAULT_KEYS
            .iter()
            .map(|key| (*key).to_string())
            .collect()
    } else {
        body.keys
    };

    let mut records = Vec::new();
    let mut sessions = Vec::new();
    for (ev, data, status) in &prepared {
        let selected =
            body.session_ids.is_empty() || body.session_ids.iter().any(|sid| sid == &ev.id);
        if !selected {
            continue;
        }
        let mut contributed = 0usize;
        if let Some(data) = data {
            for event in &data.events {
                if event.ts.is_none() {
                    continue;
                }
                records.push(correlation::Record::from_event(&ev.id, &ev.label, event));
                contributed += 1;
            }
        }
        sessions.push(CaseSessionCount {
            id: ev.id.clone(),
            label: ev.label.clone(),
            status: status.clone(),
            total: contributed,
        });
    }

    let links = correlation::correlate(&records, window_seconds, &keys);
    Json(CorrelateOut {
        case_id: id,
        window_seconds,
        keys,
        hypothesis: true,
        total: links.len(),
        truncated: links.len() >= correlation::MAX_LINKS,
        links,
        sessions,
    })
    .into_response()
}

#[derive(Deserialize)]
struct PinBody {
    from: case::RecordRef,
    to: case::RecordRef,
    #[serde(default)]
    reason: String,
}

async fn add_pinned_link(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<PinBody>,
) -> Response {
    if let Some(response) = write_denied(&state, &headers) {
        return response;
    }
    let link = case::PinnedLink {
        from: body.from,
        to: body.to,
        reason: body.reason,
    };
    match state.cases.upsert_pinned_link(&id, link) {
        Ok(manifest) => {
            audit_case(&state, "pin.write", "ok", &manifest);
            Json(json!({
                "pinned_links": manifest.pinned_links,
                "total": manifest.pinned_links.len(),
            }))
            .into_response()
        }
        Err(e) => {
            audit_error(&state, "pin.write", &e);
            case_err(e)
        }
    }
}

async fn remove_pinned_link(
    State(state): State<AppState>,
    Path((id, index)): Path<(String, usize)>,
    headers: HeaderMap,
) -> Response {
    if let Some(response) = write_denied(&state, &headers) {
        return response;
    }
    match state.cases.remove_pinned_link(&id, index) {
        Ok(manifest) => {
            audit_case(&state, "pin.remove", "ok", &manifest);
            Json(json!({
                "pinned_links": manifest.pinned_links,
                "total": manifest.pinned_links.len(),
            }))
            .into_response()
        }
        Err(e) => {
            audit_error(&state, "pin.remove", &e);
            case_err(e)
        }
    }
}

// ---------------------------------------------------------------------------
// Export and import
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CaseExportBody {
    /// `csv`, `jsonl` or `case_json`; defaults to `csv`.
    #[serde(default)]
    format: String,
    /// Optional subset of evidence; empty means every ready evidence.
    #[serde(default)]
    session_ids: Vec<String>,
    #[serde(default)]
    include_xml: bool,
    /// CSV field separator: comma (default), semicolon, tab or pipe.
    #[serde(default)]
    csv_delimiter: String,
    /// Same filter names as `/events`; applied per evidence.
    #[serde(default)]
    filters: HashMap<String, String>,
}

/// Builds rows from every selected ready evidence. The returned rows borrow the
/// prepared `SessionData`, so the caller must keep `prepared` alive while it
/// renders (the compiler enforces this).
fn case_export_rows<'a>(
    prepared: &'a [(case::EvidenceRef, Option<Arc<model::SessionData>>, String)],
    manifest: &'a case::CaseManifest,
    selected: &[String],
    filters: &HashMap<String, String>,
) -> Vec<export::ExportRow<'a>> {
    let annotations: HashMap<(String, u64), &case::Annotation> = manifest
        .annotations
        .iter()
        .map(|a| ((a.session_id.clone(), a.record_id), a))
        .collect();
    let mut rows = Vec::new();
    for (ev, data, _) in prepared {
        if !selected.is_empty() && !selected.iter().any(|sid| sid == &ev.id) {
            continue;
        }
        let Some(data) = data else { continue };
        let indices = if filters.is_empty() {
            (0..data.events.len() as u32).collect()
        } else {
            query::filter_events(data, filters)
        };
        for index in indices {
            let event = &data.events[index as usize];
            let annotation = event
                .record_id
                .parse::<u64>()
                .ok()
                .and_then(|rid| annotations.get(&(ev.id.clone(), rid)).copied());
            rows.push(export::ExportRow {
                session_id: &ev.id,
                label: &ev.label,
                event,
                annotation,
            });
        }
    }
    rows
}

async fn export_case(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<CaseExportBody>,
) -> Response {
    if let Some(response) = write_denied(&state, &headers) {
        return response;
    }
    let started = Instant::now();
    let manifest = match state.cases.load(&id) {
        Ok(manifest) => manifest,
        Err(e) => {
            audit_error(&state, "export.case", &e);
            return case_err(e);
        }
    };
    let format = if body.format.trim().is_empty() {
        "csv".to_string()
    } else {
        body.format.trim().to_ascii_lowercase()
    };
    if !matches!(format.as_str(), "csv" | "jsonl" | "case_json") {
        return err(
            StatusCode::BAD_REQUEST,
            "format must be csv, jsonl or case_json",
        );
    }
    let Some(delimiter) = export::parse_delimiter(&body.csv_delimiter) else {
        return err(
            StatusCode::BAD_REQUEST,
            "csv_delimiter must be comma, semicolon, tab or pipe",
        );
    };

    let prepared = case_evidence(&state, &manifest);
    let paths: HashMap<String, PathBuf> = manifest
        .evidence
        .iter()
        .map(|ev| (ev.id.clone(), PathBuf::from(&ev.path)))
        .collect();
    let rows = case_export_rows(&prepared, &manifest, &body.session_ids, &body.filters);
    let events = rows.len();

    let body_bytes = match format.as_str() {
        "case_json" => match export::render_case_json(&manifest) {
            Ok(text) => text.into_bytes(),
            Err(e) => {
                return err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("cannot serialise case: {e}"),
                )
            }
        },
        "jsonl" => export::render_jsonl_with_paths(
            &rows,
            export::Options {
                include_xml: body.include_xml,
                delimiter,
            },
            &|sid| paths.get(sid).cloned(),
        )
        .into_bytes(),
        _ => export::render_csv_with_paths(
            &rows,
            export::Options {
                include_xml: body.include_xml,
                delimiter,
            },
            &|sid| paths.get(sid).cloned(),
        )
        .into_bytes(),
    };

    let extension = match format.as_str() {
        "case_json" => "json",
        "jsonl" => "jsonl",
        _ => "csv",
    };
    let filename = format!(
        "case-{}-{}.{}",
        chrono::Utc::now().format("%Y%m%d-%H%M%S"),
        &uuid::Uuid::new_v4().simple().to_string()[..8],
        extension
    );
    let path = match state.cases.write_export(&id, &filename, &body_bytes) {
        Ok(path) => path,
        Err(e) => {
            audit_error(&state, "export.case", &e);
            return case_err(e);
        }
    };

    let mut entry = audit::entry("export.case", "ok");
    entry.case_id = Some(id.clone());
    entry.path = Some(path.display().to_string());
    entry.events = Some(events as u64);
    entry.duration_ms = Some(started.elapsed().as_millis() as u64);
    state.audit.record(entry);

    Json(json!({
        "format": format,
        "path": path.display().to_string(),
        "bytes": body_bytes.len(),
        "events": events,
        "include_xml": body.include_xml,
        "evidence_files_written": 0,
        "evidence_paths_copied": 0,
    }))
    .into_response()
}

/// Validates one imported evidence reference. The manifest may be untrusted, so
/// the path is re-checked against the allowlist and the hash is recomputed; a
/// mismatch is recorded as `tampered` and the file is not parsed.
fn import_evidence(
    mut ev: case::EvidenceRef,
    allowlist: &evidence::Allowlist,
    max_file_bytes: u64,
) -> Result<case::EvidenceRef, case::CaseError> {
    let valid = evidence::validate(&ev.path, allowlist, max_file_bytes)?;
    let actual = evidence::sha256_file(&valid.path).map_err(|e| {
        case::CaseError::Invalid(format!("cannot hash {}: {e}", valid.path.display()))
    })?;
    let recorded = ev.sha256.trim().to_ascii_lowercase();
    ev.path = valid.path.display().to_string();
    ev.original_name = valid.original_name;
    ev.size = valid.size;
    if recorded.is_empty() {
        ev.sha256 = actual;
        ev.parse = case::ParseState::pending();
    } else if recorded != actual {
        ev.parse.status = "tampered".to_string();
        ev.parse.events = 0;
        ev.parse.errors = 0;
    } else {
        ev.parse = case::ParseState::pending();
    }
    Ok(ev)
}

async fn import_case(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(value): Json<serde_json::Value>,
) -> Response {
    if let Some(response) = write_denied(&state, &headers) {
        return response;
    }
    let manifest = match case::from_value(value) {
        Ok(manifest) => manifest,
        Err(e) => {
            audit_error(&state, "case.import", &e);
            return case_err(e);
        }
    };
    let store = Arc::clone(&state.cases);
    let allowlist = Arc::clone(&state.allowlist);
    let max_file = state.cases.quotas().max_file_bytes;
    let prepared = tokio::task::spawn_blocking(move || {
        let mut manifest = manifest;
        let mut seen = std::collections::HashSet::new();
        let mut checked = Vec::with_capacity(manifest.evidence.len());
        for ev in manifest.evidence.drain(..) {
            let ev = import_evidence(ev, &allowlist, max_file)?;
            if !seen.insert(ev.path.clone()) {
                return Err(case::CaseError::Schema(format!(
                    "imported evidence path {} appears twice",
                    ev.path
                )));
            }
            checked.push(ev);
        }
        manifest.evidence = checked;
        store.import(manifest)
    })
    .await;

    let manifest = match prepared {
        Ok(Ok(manifest)) => manifest,
        Ok(Err(e)) => {
            audit_error(&state, "case.import", &e);
            return case_err(e);
        }
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };

    for ev in &manifest.evidence {
        if ev.parse.status != "tampered" {
            start_evidence(&state, &manifest.case_id, ev);
        }
    }
    audit_case(&state, "case.import", "ok", &manifest);
    (StatusCode::CREATED, Json(case_out(&state, manifest))).into_response()
}

// ---------------------------------------------------------------------------
// Notebook: annotations and saved searches
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct AnnotationBody {
    session_id: String,
    /// Accepted as a number, as the schema stores it. The string form the UI
    /// holds is converted before the call.
    record_id: u64,
    #[serde(default)]
    starred: bool,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    note: String,
}

#[derive(Deserialize)]
struct SavedSearchBody {
    name: String,
    filter: String,
}

/// Star / tag / note one record. Writing an annotation that carries nothing
/// removes it, so un-starring is the same call with `starred: false`.
async fn put_annotation(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<AnnotationBody>,
) -> Response {
    if let Some(response) = write_denied(&state, &headers) {
        return response;
    }
    let annotation = case::Annotation {
        session_id: body.session_id,
        record_id: body.record_id,
        starred: body.starred,
        tags: body.tags,
        note: body.note,
    };
    match state.cases.upsert_annotation(&id, annotation) {
        Ok(manifest) => {
            audit_case(&state, "annotation.write", "ok", &manifest);
            Json(json!({
                "annotations": manifest.annotations,
                "total": manifest.annotations.len(),
            }))
            .into_response()
        }
        Err(e) => {
            audit_error(&state, "annotation.write", &e);
            case_err(e)
        }
    }
}

async fn put_saved_search(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<SavedSearchBody>,
) -> Response {
    if let Some(response) = write_denied(&state, &headers) {
        return response;
    }
    match state
        .cases
        .upsert_saved_search(&id, &body.name, &body.filter)
    {
        Ok(manifest) => {
            audit_case(&state, "saved_search.write", "ok", &manifest);
            Json(json!({
                "saved_searches": manifest.saved_searches,
                "total": manifest.saved_searches.len(),
            }))
            .into_response()
        }
        Err(e) => {
            audit_error(&state, "saved_search.write", &e);
            case_err(e)
        }
    }
}

async fn remove_saved_search(
    State(state): State<AppState>,
    Path((id, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if let Some(response) = write_denied(&state, &headers) {
        return response;
    }
    match state.cases.remove_saved_search(&id, &name) {
        Ok(manifest) => {
            audit_case(&state, "saved_search.remove", "ok", &manifest);
            Json(json!({
                "saved_searches": manifest.saved_searches,
                "total": manifest.saved_searches.len(),
            }))
            .into_response()
        }
        Err(e) => {
            audit_error(&state, "saved_search.remove", &e);
            case_err(e)
        }
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn index(State(state): State<AppState>) -> Response {
    serve_root_file(&state, "index.html", "text/html; charset=utf-8").await
}

/// Reads one file from the application root and returns it as a response.
async fn serve_root_file(state: &AppState, name: &str, content_type: &str) -> Response {
    match tokio::fs::read(state.root.join(name)).await {
        Ok(bytes) => Response::builder()
            .header(header::CONTENT_TYPE, content_type)
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::from(bytes))
            .unwrap(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

/// Static UI assets live in `src/`. Each route names its file explicitly, so a
/// request can never reach anything else on disk.
async fn style_css(State(state): State<AppState>) -> Response {
    serve_root_file(&state, "src/style.css", "text/css; charset=utf-8").await
}

async fn app_js(State(state): State<AppState>) -> Response {
    serve_root_file(&state, "src/app.js", "text/javascript; charset=utf-8").await
}

fn get_session(state: &AppState, id: &str) -> Option<Arc<Session>> {
    state.sessions.read().unwrap().get(id).cloned()
}

#[derive(Serialize)]
struct StatusOut {
    status: &'static str,
    total: usize,
    parsed: u64,
    percent: Option<u8>,
    phase: &'static str,
    engine: &'static str,
    error: String,
    /// Number of parse problems, including those beyond the kept sample.
    parse_error_count: u64,
    /// First `MAX_PARSE_ISSUES` problems, so a broken record is diagnosable.
    parse_issues: Vec<ParseIssue>,
}

async fn status(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let Some(session) = get_session(&state, &id) else {
        return err(StatusCode::NOT_FOUND, "Session not found");
    };
    let st = session.state.read().unwrap();
    let (status, total) = match st.status {
        Status::Parsing => ("parsing", 0),
        Status::Done => ("done", st.data.as_ref().map(|d| d.len()).unwrap_or(0)),
        Status::Error => ("error", 0),
    };
    let (parse_error_count, parse_issues) = match st.data.as_ref() {
        Some(data) => (data.errors, data.parse_issues.clone()),
        None => (0, Vec::new()),
    };
    Json(StatusOut {
        status,
        total,
        parsed: st.parsed,
        percent: st.percent,
        phase: st.phase,
        engine: "rust",
        error: st.error.clone(),
        parse_error_count,
        parse_issues,
    })
    .into_response()
}

// The error side is a ready-to-return axum response; boxing it would only add an
// allocation on a path that is already the slow (error) case.
#[allow(clippy::result_large_err)]
fn ready(state: &AppState, id: &str) -> Result<Arc<Session>, Response> {
    let Some(session) = get_session(state, id) else {
        return Err(err(StatusCode::NOT_FOUND, "Not ready"));
    };
    if session.state.read().unwrap().status != Status::Done {
        return Err(err(StatusCode::NOT_FOUND, "Not ready"));
    }
    Ok(session)
}

async fn summary(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let session = match ready(&state, &id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(data) = session.ready() else {
        return err(StatusCode::NOT_FOUND, "Not ready");
    };

    let top_event_ids = data
        .top_event_ids
        .iter()
        .map(|(id, count)| {
            let entry = state.catalog.lookup_any(*id);
            TopEventId {
                id: *id,
                count: *count,
                label: entry.map(|e| e.title.as_str()).unwrap_or(""),
                category: entry.map(|e| e.category.as_str()).unwrap_or(""),
                triage_priority: entry
                    .map(|e| e.triage_priority.as_str())
                    .unwrap_or("unknown"),
            }
        })
        .collect();

    Json(SummaryOut {
        total: data.len(),
        errors: data.errors,
        level_counts: model::OrderedMap(&data.level_counts),
        top_sources: model::PairList(&data.top_sources),
        top_event_ids,
        timeline: &data.timeline,
    })
    .into_response()
}

fn int_param(
    params: &HashMap<String, String>,
    name: &str,
    default: usize,
    min: usize,
    max: usize,
) -> usize {
    match params.get(name).and_then(|v| v.parse::<i64>().ok()) {
        Some(v) => (v.clamp(min as i64, max as i64)) as usize,
        None => default,
    }
}

async fn events(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let session = match ready(&state, &id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(data) = session.ready() else {
        return err(StatusCode::NOT_FOUND, "Not ready");
    };

    let mut page = int_param(&params, "page", 1, 1, 1_000_000);
    let per_page = int_param(&params, "per_page", 100, 1, PER_PAGE_MAX);

    let idxs = query::filter_events(&data, &params);
    // A caller that knows the record it wants (notebook, findings, process
    // tree, logon session) should land on the page that holds it instead of
    // page 1. Unknown records leave the requested page alone.
    if let Some(focus) = params
        .get("focus_record")
        .and_then(|v| v.parse::<u64>().ok())
    {
        if let Some(pos) = idxs
            .iter()
            .position(|&i| data.events[i as usize].record_id.parse::<u64>().ok() == Some(focus))
        {
            page = pos / per_page + 1;
        }
    }
    let total_filtered = idxs.len();
    let start = (page - 1).saturating_mul(per_page);
    let end = (start + per_page).min(total_filtered);
    let page_idxs = if start >= total_filtered {
        &[][..]
    } else {
        &idxs[start..end]
    };

    let rows = page_idxs
        .iter()
        .map(|&i| RowOut::new(&data.events[i as usize]))
        .collect();

    Json(EventsOut {
        total: total_filtered,
        page,
        per_page,
        pages: total_filtered.div_ceil(per_page.max(1)),
        events: rows,
    })
    .into_response()
}

async fn event_detail(
    State(state): State<AppState>,
    Path((id, rid)): Path<(String, String)>,
) -> Response {
    let session = match ready(&state, &id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(data) = session.ready() else {
        return err(StatusCode::NOT_FOUND, "Not ready");
    };
    let Some(ev) = data.find_record(&rid) else {
        return err(StatusCode::NOT_FOUND, "Not found");
    };

    let (raw_xml, raw_xml_error) = match parse::render_record(&data.filepath, ev.chunk, ev.rec_no) {
        Ok(xml) => (xml, None),
        Err(e) => (String::new(), Some(e)),
    };

    Json(DetailOut {
        record_id: &ev.record_id,
        event_id: ev.event_id,
        level: ev.level.as_str(),
        time: &ev.time,
        ts: ev.ts,
        source: &ev.source,
        channel: &ev.channel,
        computer: &ev.computer,
        task: &ev.task,
        message: &ev.message,
        data: model::OrderedMap(&ev.data),
        notable: ev.notable,
        raw_xml,
        raw_xml_error,
    })
    .into_response()
}

async fn logon_sessions(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let session = match ready(&state, &id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(data) = session.ready() else {
        return err(StatusCode::NOT_FOUND, "Not ready");
    };

    if let Some(report) = session.logon.read().unwrap().as_ref() {
        return Json(Arc::clone(report)).into_response();
    }

    let report: Arc<LogonReport> = Arc::new(logon::build_logon_sessions(&data.events, 1000));
    *session.logon.write().unwrap() = Some(Arc::clone(&report));
    Json(report).into_response()
}

async fn export_csv(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let session = match ready(&state, &id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(data) = session.ready() else {
        return err(StatusCode::NOT_FOUND, "Not ready");
    };

    let idxs = query::filter_events(&data, &params);
    let include_xml = params
        .get("include_xml")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let Some(delimiter) =
        export::parse_delimiter(params.get("delimiter").map(String::as_str).unwrap_or(""))
    else {
        return err(
            StatusCode::BAD_REQUEST,
            "delimiter must be comma, semicolon, tab or pipe",
        );
    };
    let label = session.label();
    // An annotation is case-scoped; a session opened outside a case simply has
    // no notebook rows to attach.
    let annotations: Vec<case::Annotation> = if session.case_id.is_empty() {
        Vec::new()
    } else {
        state
            .cases
            .load(&session.case_id)
            .map(|manifest| manifest.annotations)
            .unwrap_or_default()
    };
    let by_record: HashMap<u64, &case::Annotation> = annotations
        .iter()
        .filter(|a| a.session_id == id)
        .map(|a| (a.record_id, a))
        .collect();
    let rows: Vec<export::ExportRow> = idxs
        .iter()
        .map(|&i| {
            let event = &data.events[i as usize];
            let annotation = event
                .record_id
                .parse::<u64>()
                .ok()
                .and_then(|rid| by_record.get(&rid).copied());
            export::ExportRow {
                session_id: &id,
                label: &label,
                event,
                annotation,
            }
        })
        .collect();
    let body = export::render_csv_with_paths(
        &rows,
        export::Options {
            include_xml,
            delimiter,
        },
        &|_| Some(data.filepath.clone()),
    );

    Response::builder()
        .header(header::CONTENT_TYPE, "text/csv; charset=utf-8")
        .header(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=evtx_events.csv"),
        )
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(body))
        .unwrap()
}

// ---------------------------------------------------------------------------
// MCP endpoints: gate + enable/disable/rotate/reveal, no restart required
// ---------------------------------------------------------------------------

fn persist_mcp(state: &AppState) {
    let cfg = config::McpConfig {
        mcp_enabled: state.mcp.is_enabled(),
        mcp_token: state.mcp.token(),
        evidence_roots: state
            .allowlist
            .roots()
            .iter()
            .map(|p| p.display().to_string())
            .collect(),
    };
    if let Err(e) = config::save(&cfg) {
        eprintln!("evtx_workbench: cannot save MCP config: {e}");
    }
}

async fn mcp_status(State(state): State<AppState>) -> Response {
    Json(state.mcp.status()).into_response()
}

fn forbidden_origin() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({"error": "cross-origin request rejected"})),
    )
        .into_response()
}

async fn mcp_enable(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(response) = write_denied(&state, &headers) {
        return response;
    }
    if let Some(reason) = state.mcp.blocked_reason {
        let mut entry = audit::entry("mcp.enable", "rejected");
        entry.detail = Some(reason.to_string());
        state.audit.record(entry);
        return (
            StatusCode::CONFLICT,
            Json(json!({"error": "MCP cannot be enabled on this bind address", "blocked_reason": reason})),
        )
            .into_response();
    }
    // Keep an existing token; only create one when there is none yet.
    let mut token = state.mcp.token();
    if token.is_empty() {
        token = config::generate_token();
        state.mcp.set_token(token.clone());
    }
    state.mcp.set_enabled(true);
    persist_mcp(&state);
    state.audit.record(audit::entry("mcp.enable", "ok"));
    Json(json!({"enabled": true, "url": state.mcp.url(), "token": token})).into_response()
}

async fn mcp_disable(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(response) = write_denied(&state, &headers) {
        return response;
    }
    state.mcp.set_enabled(false);
    // Existing SSE streams would otherwise keep reading the logs.
    state.mcp.clear_sessions();
    persist_mcp(&state);
    state.audit.record(audit::entry("mcp.disable", "ok"));
    Json(json!({"enabled": false})).into_response()
}

async fn mcp_rotate(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(response) = write_denied(&state, &headers) {
        return response;
    }
    if let Some(reason) = state.mcp.blocked_reason {
        let mut entry = audit::entry("mcp.rotate", "rejected");
        entry.detail = Some(reason.to_string());
        state.audit.record(entry);
        return (
            StatusCode::CONFLICT,
            Json(json!({"error": "MCP cannot be enabled on this bind address", "blocked_reason": reason})),
        )
            .into_response();
    }
    let token = config::generate_token();
    state.mcp.set_token(token.clone());
    // A new token means new sessions: every session id issued under the old one
    // is dropped, so a leaked token cannot keep an established stream alive.
    state.mcp.clear_sessions();
    persist_mcp(&state);
    state.audit.record(audit::entry("mcp.rotate", "ok"));
    Json(json!({"enabled": state.mcp.is_enabled(), "url": state.mcp.url(), "token": token}))
        .into_response()
}

/// Re-show the persisted token without changing it. Rotate is the only action
/// that issues a new token and drops established sessions; reveal is safe after
/// a browser reload, where the UI only remembers the masked value.
async fn mcp_reveal(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(response) = write_denied(&state, &headers) {
        return response;
    }
    state.audit.record(audit::entry("mcp.reveal", "ok"));
    Json(json!({"token": state.mcp.token(), "enabled": state.mcp.is_enabled()})).into_response()
}

async fn mcp_entry(
    state: AppState,
    service: Arc<StreamableHttpService<mcp::EvtxMcp, LocalSessionManager>>,
    req: Request,
) -> Response {
    // Off looks like nothing is there at all.
    if !state.mcp.is_enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    if !state.mcp.token_ok(req.headers()) {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer realm=\"evtx-workbench\"")],
            Json(json!({"error": "invalid or missing MCP token"})),
        )
            .into_response();
    }
    if !state.mcp.origin_allowed(req.headers()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    // A session id from before a disable/rotate is no longer valid; the agent
    // has to run `initialize` again (that request carries no session header).
    if !state.mcp.session_allowed(req.headers()) {
        return (
            StatusCode::BAD_REQUEST,
            [(header::WWW_AUTHENTICATE, "Bearer realm=\"evtx-workbench\"")],
            Json(json!({
                "error": "unknown or expired MCP session; disconnect and initialize again"
            })),
        )
            .into_response();
    }

    let response = service.handle(req).await.map(Body::new).into_response();
    if let Some(id) = response
        .headers()
        .get(mcp::SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
    {
        state.mcp.note_session(id);
    }
    response
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

fn new_mcp_service(
    sessions: &mcp::Sessions,
    cases: &Arc<case::CaseStore>,
) -> Arc<StreamableHttpService<mcp::EvtxMcp, LocalSessionManager>> {
    let sessions = Arc::clone(sessions);
    let cases = Arc::clone(cases);
    Arc::new(
        StreamableHttpService::<mcp::EvtxMcp, LocalSessionManager>::new(
            move || Ok(mcp::EvtxMcp::new(Arc::clone(&sessions), Arc::clone(&cases))),
            Arc::new(LocalSessionManager::default()),
            StreamableHttpServerConfig::default(),
        ),
    )
}

fn build_app(
    state: AppState,
    mcp_service: Arc<StreamableHttpService<mcp::EvtxMcp, LocalSessionManager>>,
) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/style.css", get(style_css))
        .route("/app.js", get(app_js))
        .route("/status/{id}", get(status))
        .route("/summary/{id}", get(summary))
        .route("/events/{id}", get(events))
        .route("/event_detail/{id}/{rid}", get(event_detail))
        .route("/logon_sessions/{id}", get(logon_sessions))
        .route("/export/{id}", get(export_csv))
        .route("/api/cases", get(list_cases).post(create_case))
        .route("/api/cases/import", post(import_case))
        .route("/api/browse", get(browse_path))
        .route(
            "/api/cases/{id}",
            get(get_case).put(update_case).delete(delete_case),
        )
        .route("/api/cases/{id}/open", post(open_case))
        .route("/api/cases/{id}/close", post(close_case))
        .route("/api/cases/{id}/export", post(export_case))
        .route("/api/cases/{id}/events", get(case_events))
        .route("/api/cases/{id}/overview", get(case_overview))
        .route("/api/cases/{id}/findings", get(case_findings))
        .route("/api/cases/{id}/correlate", post(case_correlate))
        .route("/api/cases/{id}/pinned-links", put(add_pinned_link))
        .route(
            "/api/cases/{id}/pinned-links/{index}",
            delete(remove_pinned_link),
        )
        .route("/findings/{id}", get(findings_for_session))
        .route("/process_tree/{id}", get(process_tree))
        .route("/api/cases/{id}/evidence", post(add_evidence))
        .route("/api/cases/{id}/evidence/{eid}", delete(remove_evidence))
        .route("/api/cases/{id}/annotations", put(put_annotation))
        .route("/api/cases/{id}/saved-searches", put(put_saved_search))
        .route(
            "/api/cases/{id}/saved-searches/{name}",
            delete(remove_saved_search),
        )
        .route("/api/mcp/status", get(mcp_status))
        .route("/api/mcp/enable", post(mcp_enable))
        .route("/api/mcp/disable", post(mcp_disable))
        .route("/api/mcp/rotate", post(mcp_rotate))
        .route("/api/mcp/reveal", post(mcp_reveal))
        .route(
            "/mcp",
            any(move |State(state): State<AppState>, req: Request| {
                let service = Arc::clone(&mcp_service);
                async move { mcp_entry(state, service, req).await }
            }),
        )
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() {
    if std::env::args().nth(1).as_deref() == Some("doctor") {
        if !identity::doctor() {
            std::process::exit(1);
        }
        return;
    }

    let root = std::env::var("EVTXWB_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    let port: u16 = std::env::var("EVTXWB_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(identity::DEFAULT_PORT);
    let host = std::env::var("HOST").unwrap_or_else(|_| "127.0.0.1".to_string());

    // Config file first, then the environment overrides.
    let mut cfg = config::load();
    if let Ok(v) = std::env::var("EVTXWB_MCP") {
        match v.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "on" | "yes" => cfg.mcp_enabled = true,
            "0" | "false" | "off" | "no" => cfg.mcp_enabled = false,
            _ => {}
        }
    }
    if let Ok(v) = std::env::var("EVTXWB_MCP_TOKEN") {
        if !v.trim().is_empty() {
            cfg.mcp_token = v.trim().to_string();
        }
    }

    // DNS-rebinding defence: loopback binds only, unless explicitly overridden.
    let allow_remote = std::env::var("EVTXWB_MCP_ALLOW_REMOTE")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    let loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1" | "[::1]");
    let blocked_reason = if loopback || allow_remote {
        None
    } else {
        Some("non_loopback_host")
    };

    if cfg.mcp_enabled && cfg.mcp_token.is_empty() {
        cfg.mcp_token = config::generate_token();
        if let Err(e) = config::save(&cfg) {
            eprintln!("evtx_workbench: cannot save MCP config: {e}");
        }
    }

    let store = case::CaseStore::new(case::cases_dir(), case::Quotas::from_env());
    if let Err(e) = store.ensure_layout() {
        eprintln!(
            "evtx_workbench: cannot prepare case storage: {}",
            e.message()
        );
    }
    let allowlist = evidence::Allowlist::resolve(&cfg.evidence_roots);

    let state = AppState {
        sessions: Arc::new(std::sync::RwLock::new(HashMap::new())),
        root: Arc::new(root),
        mcp: Arc::new(mcp::McpControl::new(
            cfg.mcp_enabled,
            cfg.mcp_token,
            blocked_reason,
            port,
        )),
        catalog: catalog::Catalog::bundled(),
        cases: Arc::new(store),
        allowlist: Arc::new(allowlist),
        audit: Arc::new(audit::AuditLog::from_env()),
    };

    let mcp_service = new_mcp_service(&state.sessions, &state.cases);
    let app = build_app(state, mcp_service);

    let addr = format!("{host}:{port}");
    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot bind {addr}: {e}");
            std::process::exit(1);
        }
    };
    print_startup_banner(&addr);
    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("server error: {e}");
        std::process::exit(1);
    }
}

const BANNER: &str = r#"
  ╔══════════════════════════════════════════════════════════════╗
  ║                    D R   E V T X   W O R K B E N C H         ║
  ║              case-based Windows event log analysis          ║
  ╚══════════════════════════════════════════════════════════════╝
"#;

/// Startup banner: the title, the URL to open, and how to get there.
/// Colour is only emitted on a terminal so redirected output stays plain text.
fn print_startup_banner(addr: &str) {
    let url = format!("http://{addr}");
    let (green_bold, reset) = if std::io::stdout().is_terminal() {
        ("\x1b[1;32m", "\x1b[0m")
    } else {
        ("", "")
    };
    println!("{BANNER}");
    println!("  {green_bold}Listening on {url}{reset}");
    println!();
    println!("  Open your browser, then copy and paste this URL:");
    println!("    {url}");
    println!();
    println!("  Press Ctrl+C to stop the server.");
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use tower::ServiceExt;

    struct TestEnv {
        state: AppState,
        /// Directory the case store writes to; removed by `Drop`.
        cases: PathBuf,
    }

    impl Drop for TestEnv {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.cases);
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("evtxwb_{tag}_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join(name)
    }

    /// A state whose evidence roots are exactly `roots`, so no test depends on
    /// `HOME` or on the working directory.
    fn env_with(roots: &[&std::path::Path], quotas: case::Quotas, enabled: bool) -> TestEnv {
        let cases = temp_dir("cases");
        let audit = cases.join("audit.jsonl");
        TestEnv {
            state: AppState {
                sessions: Arc::new(std::sync::RwLock::new(HashMap::new())),
                root: Arc::new(PathBuf::from("..")),
                mcp: Arc::new(mcp::McpControl::new(
                    enabled,
                    "evtx_testtoken".to_string(),
                    None,
                    identity::DEFAULT_PORT,
                )),
                catalog: catalog::Catalog::bundled(),
                cases: Arc::new(case::CaseStore::new(cases.clone(), quotas)),
                allowlist: Arc::new(evidence::Allowlist::from_list(
                    roots.iter().map(|p| p.display().to_string()),
                )),
                audit: Arc::new(audit::AuditLog::new(audit)),
            },
            cases,
        }
    }

    fn test_env() -> TestEnv {
        let fixtures = fixture("").parent().map(|p| p.to_path_buf()).unwrap();
        env_with(&[&fixtures], case::Quotas::default(), false)
    }

    fn test_state(enabled: bool) -> AppState {
        env_with(&[], case::Quotas::default(), enabled)
            .state
            .clone()
    }

    fn test_app(state: AppState) -> Router {
        let service = new_mcp_service(&state.sessions, &state.cases);
        build_app(state, service)
    }

    fn request(
        method: &str,
        uri: &str,
        token: Option<&str>,
        origin: Option<&str>,
    ) -> Request<Body> {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(origin) = origin {
            builder = builder.header(header::ORIGIN, origin);
        }
        builder.body(Body::empty()).unwrap()
    }

    fn json_request(method: &str, uri: &str, body: serde_json::Value) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    async fn body_json(response: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    }

    /// Creates a case through the real endpoint and returns its manifest JSON.
    async fn create_case(app: Router, path: &str) -> (StatusCode, serde_json::Value) {
        let response = app
            .oneshot(json_request(
                "POST",
                "/api/cases",
                json!({ "title": "INC-2026-0142", "path": path }),
            ))
            .await
            .unwrap();
        let status = response.status();
        (status, body_json(response).await)
    }

    #[tokio::test]
    async fn mcp_off_looks_absent() {
        let app = test_app(test_state(false));
        let response = app
            .oneshot(request("POST", "/mcp", Some("evtx_testtoken"), None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn mcp_without_token_is_401_with_challenge() {
        let app = test_app(test_state(true));
        let response = app
            .oneshot(request("POST", "/mcp", None, None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let challenge = response
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        assert!(challenge.contains("Bearer"), "challenge was {challenge:?}");
        assert!(challenge.contains("realm=\"evtx-workbench\""));
    }

    #[tokio::test]
    async fn mcp_with_wrong_token_is_401() {
        let app = test_app(test_state(true));
        let response = app
            .oneshot(request("POST", "/mcp", Some("evtx_wrong"), None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn mcp_with_foreign_origin_is_403() {
        let app = test_app(test_state(true));
        let response = app
            .oneshot(request(
                "POST",
                "/mcp",
                Some("evtx_testtoken"),
                Some("http://evil.example"),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn control_endpoints_reject_cross_origin_posts() {
        for uri in [
            "/api/mcp/enable",
            "/api/mcp/disable",
            "/api/mcp/rotate",
            "/api/mcp/reveal",
        ] {
            let app = test_app(test_state(true));
            let response = app
                .oneshot(request("POST", uri, None, Some("http://evil.example")))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{uri}");
        }
    }

    #[tokio::test]
    async fn control_endpoints_accept_native_clients() {
        // No Origin header is a native client (curl, the test itself), so the
        // status endpoint must stay reachable.
        let app = test_app(test_state(true));
        let response = app
            .oneshot(request("GET", "/api/mcp/status", None, None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn reveal_returns_the_existing_token_without_rotating_or_dropping_sessions() {
        let state = test_state(true);
        state.mcp.note_session("live-session");

        for _ in 0..2 {
            let app = test_app(state.clone());
            let response = app
                .oneshot(request("POST", "/api/mcp/reveal", None, None))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["token"], "evtx_testtoken");
            assert_eq!(body["enabled"], true);
        }
        assert_eq!(state.mcp.token(), "evtx_testtoken");
        assert_eq!(state.mcp.session_count(), 1);
    }

    #[tokio::test]
    async fn stale_mcp_session_is_rejected() {
        let state = test_state(true);
        state.mcp.note_session("current-session");
        state.mcp.clear_sessions();
        let app = test_app(state);

        let builder = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header(header::AUTHORIZATION, "Bearer evtx_testtoken")
            .header(mcp::SESSION_HEADER, "stale-session");
        let response = app
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    // -----------------------------------------------------------------------
    // Case REST: create / open / delete by path
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn create_case_from_a_path_hashes_the_file_and_starts_parsing() {
        let env = test_env();
        let app = test_app(env.state.clone());
        let path = fixture("CA_4624_4625_LogonType2_LogonProc_chrome.evtx");

        let (status, body) = create_case(app, &path.display().to_string()).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["schema_version"], 1);
        assert_eq!(body["title"], "INC-2026-0142");
        assert_eq!(body["timezone"], "UTC");
        let evidence = &body["evidence"][0];
        assert_eq!(
            evidence["original_name"],
            path.file_name().unwrap().to_str().unwrap()
        );
        assert_eq!(evidence["sha256"].as_str().unwrap().len(), 64);
        assert!(evidence["size"].as_u64().unwrap() > 0);
        assert!(evidence["path"].as_str().unwrap().starts_with('/'));
        assert_eq!(evidence["parse"]["status"], "pending");
        // The manifest is on disk, mode 0600, in a 0700 directory.
        let case_id = body["case_id"].as_str().unwrap().to_string();
        let manifest = env.cases.join(&case_id).join("case.json");
        assert!(manifest.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&manifest).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let dir_mode = std::fs::metadata(env.cases.join(&case_id))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
        }
        // The evidence file itself is untouched and still where it was.
        assert!(path.exists());
    }

    #[tokio::test]
    async fn a_changed_file_is_reported_as_tamper_and_not_parsed() {
        let evidence_dir = temp_dir("evidence");
        let file = evidence_dir.join("Security.evtx");
        std::fs::copy(fixture("kerberos_pwd_spray_4771.evtx"), &file).unwrap();

        let env = env_with(&[&evidence_dir], case::Quotas::default(), false);
        let app = test_app(env.state.clone());
        let (status, body) = create_case(app, &file.display().to_string()).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let case_id = body["case_id"].as_str().unwrap().to_string();
        let expected = body["evidence"][0]["sha256"].as_str().unwrap().to_string();

        // Rewrite the bytes after the hash was taken.
        let mut bytes = std::fs::read(&file).unwrap();
        bytes.push(0);
        std::fs::write(&file, bytes).unwrap();

        let app = test_app(env.state.clone());
        let response = app
            .oneshot(request(
                "POST",
                &format!("/api/cases/{case_id}/open"),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["evidence"][0]["parse"]["status"], "tampered");
        assert_eq!(body["evidence"][0]["parse"]["events"], 0);
        // No session was created for the tampered entry, so nothing can serve
        // bytes that no longer match the recorded hash.
        assert_eq!(body["live"][0]["phase"], "idle");
        let recorded = body["evidence"][0]["sha256"].as_str().unwrap();
        assert_eq!(recorded, expected);

        std::fs::remove_dir_all(&evidence_dir).unwrap();
    }

    #[tokio::test]
    async fn a_path_outside_the_allowlist_is_rejected_with_the_allowed_roots() {
        let allowed = temp_dir("allowed");
        let outside = temp_dir("outside");
        let file = outside.join("Security.evtx");
        std::fs::write(&file, b"x").unwrap();

        let env = env_with(&[&allowed], case::Quotas::default(), false);
        let app = test_app(env.state.clone());
        let (status, body) = create_case(app, &file.display().to_string()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["kind"], "forbidden");
        assert!(body["error"]
            .as_str()
            .unwrap()
            .contains("outside the allowed roots"));
        let roots = body["allowed_roots"].as_array().unwrap();
        assert_eq!(roots.len(), 1);
        assert!(roots[0].as_str().unwrap().contains("allowed"));
        // Nothing was written: a rejected path must not leave a case behind.
        assert_eq!(env.state.cases.list().unwrap().len(), 0);

        std::fs::remove_dir_all(&allowed).unwrap();
        std::fs::remove_dir_all(&outside).unwrap();
    }

    #[tokio::test]
    async fn browse_lists_folders_and_evtx_files_only_inside_the_roots() {
        let allowed = temp_dir("browse");
        std::fs::create_dir(allowed.join("sub")).unwrap();
        std::fs::write(allowed.join("notes.txt"), b"x").unwrap();
        std::fs::copy(
            fixture("DE_RDP_Tunneling_4624.evtx"),
            allowed.join("Security.evtx"),
        )
        .unwrap();

        let env = env_with(&[&allowed], case::Quotas::default(), false);

        // No path lists the roots, so the dialog has a starting point.
        let app = test_app(env.state.clone());
        let response = app
            .oneshot(request("GET", "/api/browse", None, None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["entries"].as_array().unwrap().len(), 1);

        let uri = format!(
            "/api/browse?path={}",
            allowed.display().to_string().replace(' ', "%20")
        );
        let app = test_app(env.state.clone());
        let response = app.oneshot(request("GET", &uri, None, None)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        let entries = body["entries"].as_array().unwrap();
        assert!(entries
            .iter()
            .any(|e| e["name"] == "sub" && e["is_dir"] == true));
        assert!(entries
            .iter()
            .any(|e| e["name"] == "Security.evtx" && e["is_dir"] == false));
        assert!(
            !entries.iter().any(|e| e["name"] == "notes.txt"),
            "non-evtx files are not listed"
        );

        // A directory outside the roots is refused instead of enumerated.
        let app = test_app(env.state.clone());
        let response = app
            .oneshot(request("GET", "/api/browse?path=/", None, None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        std::fs::remove_dir_all(&allowed).unwrap();
    }

    #[tokio::test]
    async fn deleting_a_case_removes_the_manifest_and_keeps_the_evidence_file() {
        let evidence_dir = temp_dir("evidence");
        let file = evidence_dir.join("Security.evtx");
        std::fs::copy(fixture("DE_RDP_Tunneling_4624.evtx"), &file).unwrap();

        let env = env_with(&[&evidence_dir], case::Quotas::default(), false);
        let app = test_app(env.state.clone());
        let (status, body) = create_case(app, &file.display().to_string()).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let case_id = body["case_id"].as_str().unwrap().to_string();

        let app = test_app(env.state.clone());
        let response = app
            .oneshot(request(
                "DELETE",
                &format!("/api/cases/{case_id}"),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["deleted"], case_id);
        assert_eq!(body["evidence_files_deleted"], 0);
        assert_eq!(body["evidence_paths_kept"][0], file.display().to_string());

        assert!(
            !env.cases.join(&case_id).exists(),
            "manifest directory must be gone"
        );
        assert!(file.exists(), "the evidence file is not ours to delete");

        std::fs::remove_dir_all(&evidence_dir).unwrap();
    }

    #[tokio::test]
    async fn removing_one_evidence_keeps_its_file_and_the_rest_of_the_case() {
        let evidence_dir = temp_dir("evidence");
        let first = evidence_dir.join("a.evtx");
        let second = evidence_dir.join("b.evtx");
        std::fs::copy(
            fixture("CA_4624_4625_LogonType2_LogonProc_chrome.evtx"),
            &first,
        )
        .unwrap();
        std::fs::copy(fixture("DE_RDP_Tunneling_4624.evtx"), &second).unwrap();

        let env = env_with(&[&evidence_dir], case::Quotas::default(), false);
        let app = test_app(env.state.clone());
        let (status, body) = create_case(app, &first.display().to_string()).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let case_id = body["case_id"].as_str().unwrap().to_string();

        let app = test_app(env.state.clone());
        let response = app
            .oneshot(json_request(
                "POST",
                &format!("/api/cases/{case_id}/evidence"),
                json!({ "path": second.display().to_string(), "label": "SRV01" }),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = body_json(response).await;
        assert_eq!(body["evidence"].as_array().unwrap().len(), 2);
        let eid = body["evidence"][1]["id"].as_str().unwrap().to_string();
        assert_eq!(body["evidence"][1]["label"], "SRV01");

        let app = test_app(env.state.clone());
        let response = app
            .oneshot(request(
                "DELETE",
                &format!("/api/cases/{case_id}/evidence/{eid}"),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["file_deleted"], false);
        assert_eq!(body["case"]["evidence"].as_array().unwrap().len(), 1);
        assert!(
            first.exists() && second.exists(),
            "both files must stay on disk"
        );

        std::fs::remove_dir_all(&evidence_dir).unwrap();
    }

    #[tokio::test]
    async fn the_evidence_quota_refuses_an_extra_file_and_says_why() {
        let evidence_dir = temp_dir("evidence");
        let file = evidence_dir.join("Security.evtx");
        std::fs::copy(
            fixture("CA_4624_4625_LogonType2_LogonProc_chrome.evtx"),
            &file,
        )
        .unwrap();

        let quotas = case::Quotas {
            max_evidence: 1,
            ..case::Quotas::default()
        };
        let env = env_with(&[&evidence_dir], quotas, false);
        let app = test_app(env.state.clone());
        let (status, body) = create_case(app, &file.display().to_string()).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let case_id = body["case_id"].as_str().unwrap().to_string();

        let other = evidence_dir.join("Other.evtx");
        std::fs::copy(fixture("DE_RDP_Tunneling_4624.evtx"), &other).unwrap();
        let app = test_app(env.state.clone());
        let response = app
            .oneshot(json_request(
                "POST",
                &format!("/api/cases/{case_id}/evidence"),
                json!({ "path": other.display().to_string() }),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = body_json(response).await;
        assert_eq!(body["kind"], "conflict");
        let message = body["error"].as_str().unwrap();
        assert!(message.contains("max_evidence"), "{message}");
        assert!(message.contains("EVTXWB_MAX_EVIDENCE"), "{message}");

        std::fs::remove_dir_all(&evidence_dir).unwrap();
    }

    #[tokio::test]
    async fn case_writes_reject_a_foreign_origin() {
        let env = test_env();
        let app = test_app(env.state.clone());
        let path = fixture("DE_RDP_Tunneling_4624.evtx");
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/cases")
                    .header(header::ORIGIN, "http://evil.example")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "title": "x", "path": path.display().to_string() }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(env.state.cases.list().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn close_case_drops_sessions_but_keeps_the_manifest() {
        let env = test_env();
        let app = test_app(env.state.clone());
        let path = fixture("CA_4624_4625_LogonType2_LogonProc_chrome.evtx");
        let (status, body) = create_case(app, &path.display().to_string()).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let case_id = body["case_id"].as_str().unwrap().to_string();
        let eid = body["evidence"][0]["id"].as_str().unwrap().to_string();
        assert!(env.state.sessions.read().unwrap().contains_key(&eid));

        let app = test_app(env.state.clone());
        let response = app
            .oneshot(request(
                "POST",
                &format!("/api/cases/{case_id}/close"),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(env.state.sessions.read().unwrap().is_empty());
        assert!(env.cases.join(&case_id).join("case.json").exists());
    }

    #[tokio::test]
    async fn listing_cases_returns_a_summary_row_per_case() {
        let env = test_env();
        let app = test_app(env.state.clone());
        let path = fixture("CA_4624_4625_LogonType2_LogonProc_chrome.evtx");
        let (status, body) = create_case(app, &path.display().to_string()).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");

        let app = test_app(env.state.clone());
        let response = app
            .oneshot(request("GET", "/api/cases", None, None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["total"], 1);
        let row = &body["cases"][0];
        assert_eq!(row["title"], "INC-2026-0142");
        assert_eq!(row["evidence_count"], 1);
        assert_eq!(
            row["evidence_labels"][0],
            "CA_4624_4625_LogonType2_LogonProc_chrome.evtx"
        );
        assert!(row["parse_status"].is_string());
    }

    #[tokio::test]
    async fn a_case_id_that_is_not_a_uuid_is_a_404_not_a_path() {
        let env = test_env();
        let app = test_app(env.state.clone());
        for uri in [
            "/api/cases/..%2f..%2fetc",
            "/api/cases/not-a-uuid",
            "/api/cases/00000000-0000-0000-0000-000000000000",
        ] {
            let response = app
                .clone()
                .oneshot(request("GET", uri, None, None))
                .await
                .unwrap();
            assert!(
                matches!(
                    response.status(),
                    StatusCode::NOT_FOUND | StatusCode::BAD_REQUEST
                ),
                "{uri} returned {}",
                response.status()
            );
        }
    }

    /// The UI is split into `index.html`, `src/style.css` and `src/app.js`;
    /// these routes are what the browser fetches, so they must keep working.
    #[tokio::test]
    async fn ui_assets_are_served_with_the_right_type() {
        let mut state = test_state(false);
        // `cargo test` runs from `native/`; the UI lives one level up.
        state.root = Arc::new(PathBuf::from(".."));
        let app = test_app(state);

        for (uri, content_type) in [
            ("/", "text/html"),
            ("/style.css", "text/css"),
            ("/app.js", "text/javascript"),
        ] {
            let response = app
                .clone()
                .oneshot(request("GET", uri, None, None))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{uri}");
            let got = response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            assert!(got.starts_with(content_type), "{uri} served {got:?}");
        }
    }

    #[tokio::test]
    async fn unknown_asset_is_404() {
        let mut state = test_state(false);
        state.root = Arc::new(PathBuf::from(".."));
        let app = test_app(state);
        for uri in ["/secrets.txt", "/src/app.js", "/index.html"] {
            let response = app
                .clone()
                .oneshot(request("GET", uri, None, None))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
        }
    }

    /// There is no upload endpoint in the workbench: evidence is a path.
    #[tokio::test]
    async fn there_is_no_upload_endpoint() {
        let env = test_env();
        let app = test_app(env.state.clone());
        let response = app
            .oneshot(request("POST", "/upload", None, None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    /// Polls the case until every evidence is parsed (or failed). Parsing runs
    /// on a blocking task, so the test has to wait for it like the UI does.
    async fn wait_ready(app: Router, case_id: &str) -> serde_json::Value {
        for _ in 0..300 {
            let response = app
                .clone()
                .oneshot(request("GET", &format!("/api/cases/{case_id}"), None, None))
                .await
                .unwrap();
            let body = body_json(response).await;
            let settled = body["live"]
                .as_array()
                .map(|rows| {
                    !rows.is_empty()
                        && rows
                            .iter()
                            .all(|r| r["status"] == "ready" || r["status"] == "error")
                })
                .unwrap_or(false);
            if settled {
                return body;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("case did not finish parsing");
    }

    #[tokio::test]
    async fn events_focus_record_returns_the_page_that_holds_the_record() {
        let evidence_dir = temp_dir("focus");
        let file = evidence_dir.join("DC01.evtx");
        std::fs::copy(
            fixture("CA_4624_4625_LogonType2_LogonProc_chrome.evtx"),
            &file,
        )
        .unwrap();

        let env = env_with(&[&evidence_dir], case::Quotas::default(), false);
        let app = test_app(env.state.clone());
        let (status, body) = create_case(app, &file.display().to_string()).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let case_id = body["case_id"].as_str().unwrap().to_string();
        let app = test_app(env.state.clone());
        let readiness = wait_ready(app, &case_id).await;
        let evidence_id = readiness["evidence"][0]["id"].as_str().unwrap();

        let app = test_app(env.state.clone());
        let response = app
            .oneshot(request(
                "GET",
                &format!("/events/{evidence_id}?per_page=1&page=3"),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let third = body_json(response).await;
        let third_id = third["events"][0]["record_id"]
            .as_str()
            .unwrap()
            .to_string();

        let app = test_app(env.state.clone());
        let response = app
            .oneshot(request(
                "GET",
                &format!("/events/{evidence_id}?per_page=1&focus_record={third_id}"),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let focused = body_json(response).await;
        assert_eq!(focused["page"], 3);
        assert_eq!(focused["events"][0]["record_id"], third_id.as_str());
    }

    #[tokio::test]
    async fn merged_events_and_overview_span_every_ready_evidence() {
        let evidence_dir = temp_dir("evidence");
        let first = evidence_dir.join("DC01.evtx");
        let second = evidence_dir.join("SRV01.evtx");
        std::fs::copy(
            fixture("CA_4624_4625_LogonType2_LogonProc_chrome.evtx"),
            &first,
        )
        .unwrap();
        std::fs::copy(fixture("DE_RDP_Tunneling_4624.evtx"), &second).unwrap();

        let env = env_with(&[&evidence_dir], case::Quotas::default(), false);
        let app = test_app(env.state.clone());
        let (status, body) = create_case(app, &first.display().to_string()).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let case_id = body["case_id"].as_str().unwrap().to_string();

        let app = test_app(env.state.clone());
        let response = app
            .oneshot(json_request(
                "POST",
                &format!("/api/cases/{case_id}/evidence"),
                json!({ "path": second.display().to_string(), "label": "SRV01" }),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);

        let app = test_app(env.state.clone());
        let readiness = wait_ready(app, &case_id).await;
        assert_eq!(readiness["live"].as_array().unwrap().len(), 2);
        assert!(readiness["live"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["status"] == "ready"));

        // One page of merged rows, oldest first, each naming its evidence.
        let app = test_app(env.state.clone());
        let response = app
            .oneshot(request(
                "GET",
                &format!("/api/cases/{case_id}/events?per_page=5"),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["sessions"].as_array().unwrap().len(), 2);
        assert_eq!(body["events"].as_array().unwrap().len(), 5);
        let rows = body["events"].as_array().unwrap();
        assert!(rows[0]["session_id"].is_string());
        assert!(!rows[0]["label"].as_str().unwrap().is_empty());
        for pair in rows.windows(2) {
            let a = pair[0]["ts"].as_i64();
            let b = pair[1]["ts"].as_i64();
            if let (Some(a), Some(b)) = (a, b) {
                assert!(a <= b, "merged order must be chronological");
            }
        }

        let app = test_app(env.state.clone());
        let response = app
            .oneshot(request(
                "GET",
                &format!("/api/cases/{case_id}/overview"),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let overview = body_json(response).await;
        let total = overview["total"].as_u64().unwrap();
        assert!(total > 0);
        assert!(!overview["timeline"]["buckets"]
            .as_array()
            .unwrap()
            .is_empty());
        let levels: u64 = overview["level_counts"]
            .as_object()
            .unwrap()
            .values()
            .map(|v| v.as_u64().unwrap())
            .sum();
        assert_eq!(levels, total);
        assert_eq!(overview["sessions"].as_array().unwrap().len(), 2);

        std::fs::remove_dir_all(&evidence_dir).unwrap();
    }

    /// A case with no parsed evidence still answers 200 with empty data, so the
    /// UI can show the status instead of an error page.
    #[tokio::test]
    async fn merged_reads_are_empty_while_nothing_is_ready() {
        let env = test_env();
        // Build the manifest directly and never start a parser: the evidence
        // stays `pending` for the whole test, so this cannot race the
        // background parse the way a real `create_case` call can.
        let manifest = env
            .state
            .cases
            .create("parsing")
            .expect("case should be created");
        let path = fixture("DE_RDP_Tunneling_4624.evtx");
        env.state
            .cases
            .add_evidence(
                &manifest.case_id,
                case::EvidenceRef {
                    id: "ev-pending".to_string(),
                    label: "pending".to_string(),
                    path: path.display().to_string(),
                    original_name: "DE_RDP_Tunneling_4624.evtx".to_string(),
                    sha256: String::new(),
                    size: 0,
                    added_at: 0,
                    parse: case::ParseState::pending(),
                },
            )
            .expect("evidence reference should be attached");
        let case_id = manifest.case_id;

        let app = test_app(env.state.clone());
        let response = app
            .oneshot(request(
                "GET",
                &format!("/api/cases/{case_id}/overview"),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let overview = body_json(response).await;
        assert_eq!(overview["sessions"].as_array().unwrap().len(), 1);
        assert_eq!(overview["sessions"][0]["status"], "pending");
        assert_eq!(overview["total"], 0);
    }

    #[tokio::test]
    async fn case_export_csv_carries_ts_event_data_annotations_and_pins() {
        let env = test_env();
        let app = test_app(env.state.clone());
        let path = fixture("DE_RDP_Tunneling_4624.evtx");
        let (status, body) = create_case(app, &path.display().to_string()).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let case_id = body["case_id"].as_str().unwrap().to_string();
        let evidence_id = body["evidence"][0]["id"].as_str().unwrap().to_string();

        let app = test_app(env.state.clone());
        wait_ready(app.clone(), &case_id).await;

        let response = app
            .clone()
            .oneshot(request(
                "GET",
                &format!("/api/cases/{case_id}/events?per_page=1"),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let rows = body_json(response).await;
        let record_id = rows["events"][0]["record_id"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();

        let response = app
            .clone()
            .oneshot(json_request(
                "PUT",
                &format!("/api/cases/{case_id}/annotations"),
                json!({
                    "session_id": evidence_id,
                    "record_id": record_id,
                    "starred": true,
                    "tags": ["lateral-movement"],
                    "note": "checked by analyst",
                }),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(json_request(
                "PUT",
                &format!("/api/cases/{case_id}/pinned-links"),
                json!({
                    "from": { "session_id": evidence_id, "record_id": record_id },
                    "to": { "session_id": evidence_id, "record_id": record_id + 1 },
                    "reason": "same logon id",
                }),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(json_request(
                "POST",
                &format!("/api/cases/{case_id}/export"),
                json!({ "format": "csv" }),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let out = body_json(response).await;
        let export_path = PathBuf::from(out["path"].as_str().unwrap());
        assert_eq!(out["format"], "csv");
        assert_eq!(out["evidence_files_written"], 0);
        assert!(
            export_path.starts_with(&env.cases),
            "export stayed in the case store"
        );
        let body = std::fs::read_to_string(&export_path).unwrap();
        let header = body.lines().next().unwrap();
        assert!(header.contains("ts"));
        assert!(header.contains("user"));
        assert!(header.contains("command_line"));
        assert!(header.contains("note"));
        // The annotated row carries its notebook fields.
        let annotated = body
            .lines()
            .find(|line| line.contains("checked by analyst"))
            .expect("annotated row should be exported");
        assert!(annotated.contains(&record_id.to_string()));
        assert!(annotated.contains("lateral-movement"));
        assert!(annotated.contains("true"));

        // The case export keeps both pins and annotations for a later import.
        let response = app
            .clone()
            .oneshot(json_request(
                "POST",
                &format!("/api/cases/{case_id}/export"),
                json!({ "format": "case_json" }),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let out = body_json(response).await;
        let case_body = std::fs::read_to_string(out["path"].as_str().unwrap()).unwrap();
        let case: serde_json::Value = serde_json::from_str(&case_body).unwrap();
        assert_eq!(case["annotations"][0]["record_id"], record_id);
        assert_eq!(case["pinned_links"][0]["reason"], "same logon id");
    }

    #[tokio::test]
    async fn case_export_jsonl_and_bad_format_are_handled() {
        let env = test_env();
        let app = test_app(env.state.clone());
        let path = fixture("kerberos_pwd_spray_4771.evtx");
        let (status, body) = create_case(app, &path.display().to_string()).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let case_id = body["case_id"].as_str().unwrap().to_string();

        let app = test_app(env.state.clone());
        wait_ready(app.clone(), &case_id).await;

        let response = app
            .clone()
            .oneshot(json_request(
                "POST",
                &format!("/api/cases/{case_id}/export"),
                json!({ "format": "jsonl" }),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let out = body_json(response).await;
        let first = std::fs::read_to_string(out["path"].as_str().unwrap())
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .to_string();
        let value: serde_json::Value = serde_json::from_str(&first).unwrap();
        assert!(value["ts"].is_i64());
        assert!(value["data"].is_object());
        assert!(value["event_id"].as_u64().unwrap() > 0);

        let response = app
            .oneshot(json_request(
                "POST",
                &format!("/api/cases/{case_id}/export"),
                json!({ "format": "../escape" }),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn audit_log_records_case_writes_and_exports_without_log_text() {
        let env = test_env();
        let app = test_app(env.state.clone());
        let path = fixture("DE_RDP_Tunneling_4624.evtx");
        let (status, body) = create_case(app, &path.display().to_string()).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let case_id = body["case_id"].as_str().unwrap().to_string();
        let evidence_id = body["evidence"][0]["id"].as_str().unwrap().to_string();

        let app = test_app(env.state.clone());
        wait_ready(app.clone(), &case_id).await;

        let response = app
            .clone()
            .oneshot(json_request(
                "PUT",
                &format!("/api/cases/{case_id}/annotations"),
                json!({
                    "session_id": evidence_id,
                    "record_id": 1,
                    "starred": true,
                    "tags": ["audit"],
                    "note": "SECRET-LOG-TEXT should not be copied into the audit trail",
                }),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .oneshot(json_request(
                "POST",
                &format!("/api/cases/{case_id}/export"),
                json!({ "format": "csv" }),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let audit_path = env.cases.join("audit.jsonl");
        let body = std::fs::read_to_string(&audit_path).unwrap();
        assert!(!body.contains("SECRET-LOG-TEXT"));
        let entries: Vec<serde_json::Value> = body
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let actions: Vec<&str> = entries
            .iter()
            .map(|entry| entry["action"].as_str().unwrap())
            .collect();
        assert!(actions.contains(&"case.create"));
        assert!(actions.contains(&"annotation.write"));
        assert!(actions.contains(&"export.case"));
        let export_entry = entries
            .iter()
            .find(|entry| entry["action"] == "export.case")
            .unwrap();
        assert_eq!(export_entry["case_id"], case_id);
        assert!(export_entry["events"].as_u64().unwrap() > 0);
        assert_eq!(export_entry["result"], "ok");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&audit_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[tokio::test]
    async fn exported_case_json_can_be_imported_after_deleting_the_case() {
        let env = test_env();
        let app = test_app(env.state.clone());
        let path = fixture("DE_RDP_Tunneling_4624.evtx");
        let (status, body) = create_case(app, &path.display().to_string()).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let case_id = body["case_id"].as_str().unwrap().to_string();
        let evidence_id = body["evidence"][0]["id"].as_str().unwrap().to_string();

        let app = test_app(env.state.clone());
        wait_ready(app.clone(), &case_id).await;
        let response = app
            .clone()
            .oneshot(json_request(
                "PUT",
                &format!("/api/cases/{case_id}/annotations"),
                json!({
                    "session_id": evidence_id,
                    "record_id": 1,
                    "starred": true,
                    "tags": ["roundtrip"],
                    "note": "survives export + import",
                }),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(json_request(
                "POST",
                &format!("/api/cases/{case_id}/export"),
                json!({ "format": "case_json" }),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let out = body_json(response).await;
        let manifest: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(out["path"].as_str().unwrap()).unwrap())
                .unwrap();

        let response = app
            .clone()
            .oneshot(request(
                "DELETE",
                &format!("/api/cases/{case_id}"),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(json_request("POST", "/api/cases/import", manifest))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let imported = body_json(response).await;
        assert_eq!(imported["case_id"], case_id);
        assert_eq!(imported["evidence"].as_array().unwrap().len(), 1);
        assert_eq!(
            imported["annotations"][0]["note"],
            "survives export + import"
        );
        assert_eq!(imported["annotations"][0]["tags"][0], "roundtrip");
    }

    #[tokio::test]
    async fn ui_findings_come_from_the_same_evaluator_as_the_mcp_tool() {
        let env = test_env();
        let app = test_app(env.state.clone());
        let path = fixture("kerberos_pwd_spray_4771.evtx");
        let (status, body) = create_case(app, &path.display().to_string()).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let case_id = body["case_id"].as_str().unwrap().to_string();
        let eid = body["evidence"][0]["id"].as_str().unwrap().to_string();

        let app = test_app(env.state.clone());
        wait_ready(app, &case_id).await;

        let app = test_app(env.state.clone());
        let response = app
            .oneshot(request("GET", &format!("/findings/{eid}"), None, None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let rest = body_json(response).await;

        // The UI endpoint must be the evaluator's own output, not a second
        // implementation that can drift from `find_findings`.
        let session = env
            .state
            .sessions
            .read()
            .unwrap()
            .get(&eid)
            .cloned()
            .unwrap();
        let data = session.ready().unwrap();
        let expected = serde_json::to_value(findings::evaluate(&data.events, None, None)).unwrap();
        assert_eq!(rest["findings"], expected);
        assert_eq!(
            rest["rules_version"],
            findings::RuleSet::bundled().version()
        );
        let rules = rest["available_rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r == "encoded_command"));
        assert!(rules.iter().any(|r| r == "rdp_logon_from_public_ip"));
    }

    /// The bundled fixtures carry no 4688 events, so the endpoint must say
    /// "auditing disabled" instead of drawing an empty tree that reads as
    /// "nothing ran". The tree logic itself is covered by proctree's unit tests.
    #[tokio::test]
    async fn process_tree_endpoint_reports_nodes_for_4688_evidence() {
        let env = test_env();
        let app = test_app(env.state.clone());
        let path = fixture("CA_4624_4625_LogonType2_LogonProc_chrome.evtx");
        let (status, body) = create_case(app, &path.display().to_string()).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let case_id = body["case_id"].as_str().unwrap().to_string();
        let eid = body["evidence"][0]["id"].as_str().unwrap().to_string();

        let app = test_app(env.state.clone());
        wait_ready(app, &case_id).await;

        let app = test_app(env.state.clone());
        let response = app
            .oneshot(request("GET", &format!("/process_tree/{eid}"), None, None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let tree = body_json(response).await;
        assert_eq!(tree["available"], false, "{tree}");
        assert!(tree["note"].as_str().unwrap().contains("4688"));
        assert!(tree["nodes"].as_array().unwrap().is_empty());
    }

    /// Creates a case with two evidence and waits for both parses.
    async fn two_evidence_case() -> (TestEnv, String, String, String) {
        let evidence_dir = temp_dir("evidence");
        let first = evidence_dir.join("DC01.evtx");
        let second = evidence_dir.join("SRV01.evtx");
        std::fs::copy(
            fixture("CA_4624_4625_LogonType2_LogonProc_chrome.evtx"),
            &first,
        )
        .unwrap();
        std::fs::copy(fixture("DE_RDP_Tunneling_4624.evtx"), &second).unwrap();

        let env = env_with(&[&evidence_dir], case::Quotas::default(), false);
        let app = test_app(env.state.clone());
        let (status, body) = create_case(app, &first.display().to_string()).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let case_id = body["case_id"].as_str().unwrap().to_string();
        let first_eid = body["evidence"][0]["id"].as_str().unwrap().to_string();

        let app = test_app(env.state.clone());
        let response = app
            .oneshot(json_request(
                "POST",
                &format!("/api/cases/{case_id}/evidence"),
                json!({ "path": second.display().to_string(), "label": "SRV01" }),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = body_json(response).await;
        let second_eid = body["evidence"][1]["id"].as_str().unwrap().to_string();

        let app = test_app(env.state.clone());
        wait_ready(app, &case_id).await;
        (env, case_id, first_eid, second_eid)
    }

    #[tokio::test]
    async fn case_correlation_links_only_cross_evidence_records() {
        let (env, case_id, _, _) = two_evidence_case().await;
        let app = test_app(env.state.clone());
        let response = app
            .oneshot(json_request(
                "POST",
                &format!("/api/cases/{case_id}/correlate"),
                json!({ "window_seconds": 3600 }),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["hypothesis"], true);
        assert_eq!(body["window_seconds"], 3600);
        assert_eq!(body["keys"].as_array().unwrap().len(), 5);
        assert_eq!(body["sessions"].as_array().unwrap().len(), 2);
        for link in body["links"].as_array().unwrap() {
            assert_ne!(link["from"]["session_id"], link["to"]["session_id"]);
            assert_eq!(link["hypothesis"], true);
            assert!(link["reason"].as_str().unwrap().contains('='));
        }

        // A correlation run is a write-shaped call and obeys the Origin rule.
        let app = test_app(env.state.clone());
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/cases/{case_id}/correlate"))
                    .header(header::ORIGIN, "http://evil.example")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn pinned_links_round_trip_and_reject_unknown_evidence() {
        let (env, case_id, first_eid, second_eid) = two_evidence_case().await;
        let app = test_app(env.state.clone());
        let response = app
            .oneshot(json_request(
                "PUT",
                &format!("/api/cases/{case_id}/pinned-links"),
                json!({
                    "from": { "session_id": first_eid, "record_id": 1 },
                    "to": { "session_id": second_eid, "record_id": 2 },
                    "reason": "user=svc_backup in both evidence, Δ=38s"
                }),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["total"], 1);
        assert!(body["pinned_links"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("svc_backup"));

        // The manifest holds the pin, so reopening the case keeps it.
        let app = test_app(env.state.clone());
        let response = app
            .oneshot(request("GET", &format!("/api/cases/{case_id}"), None, None))
            .await
            .unwrap();
        let case = body_json(response).await;
        assert_eq!(case["pinned_links"].as_array().unwrap().len(), 1);

        // Pinning the same pair again replaces it instead of duplicating.
        let app = test_app(env.state.clone());
        let response = app
            .oneshot(json_request(
                "PUT",
                &format!("/api/cases/{case_id}/pinned-links"),
                json!({
                    "from": { "session_id": first_eid, "record_id": 1 },
                    "to": { "session_id": second_eid, "record_id": 2 },
                    "reason": "re-pinned"
                }),
            ))
            .await
            .unwrap();
        let body = body_json(response).await;
        assert_eq!(body["total"], 1);

        let app = test_app(env.state.clone());
        let response = app
            .oneshot(request(
                "DELETE",
                &format!("/api/cases/{case_id}/pinned-links/0"),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await["total"], 0);

        let app = test_app(env.state.clone());
        let response = app
            .oneshot(json_request(
                "PUT",
                &format!("/api/cases/{case_id}/pinned-links"),
                json!({
                    "from": { "session_id": "00000000-0000-0000-0000-000000000000", "record_id": 1 },
                    "to": { "session_id": second_eid, "record_id": 2 },
                    "reason": "bogus"
                }),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
}
