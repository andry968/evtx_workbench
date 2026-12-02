const state = {
  caseId: null,
  caseTitle: null,
  caseTimezone: "UTC",
  evidence: [],
  live: {},
  loaded: {},
  annotations: {},
  savedSearches: [],
  starredCache: {},
  viewAll: false,
  view: "events",
  findingIndex: -1,
  pinnedLinks: [],
  selectedSessionId: null,
  selectedLabel: "",
  sessionId: null,
  page: 1,
  totalPages: 1,
  totalFiltered: 0,
  perPage: 100,
  search: "",
  levelFilter: [],
  noLevels: false,
  eidFilter: "",
  srcFilter: "",
  notableOnly: false,
  query: null,
  timeFrom: null,
  timeTo: null,
  timeline: null,
  selectedEvent: null,
  selectedFull: null,
  logonSessions: null,
  logonSessionsSid: null,
  activeTab: "general",
  allEvents: [], // current page events for export
  summaryData: null,
  focusRecord: null,
};

let searchTimeout = null;

// ===========================================================================
// CASE MANAGEMENT (path only: a case references files already on disk)
// ===========================================================================

const LAST_CASE_KEY = "evtxwbLastCase";
const THEME_KEY = "evtxwbTheme";

const caseForm = document.getElementById("new-case-form");

caseForm.addEventListener("submit", (event) => {
  event.preventDefault();
  createCase();
});

async function api(path, options = {}) {
  const opts = { ...options };
  opts.headers = {
    "Content-Type": "application/json",
    ...(options.headers || {}),
  };
  try {
    const response = await fetch(path, opts);
    let body = {};
    try {
      body = await response.json();
    } catch (e) {
      /* an empty or non-JSON body is still a valid failure */
    }
    return { ok: response.ok, status: response.status, body: body || {} };
  } catch (e) {
    return { ok: false, status: 0, body: { error: e.message } };
  }
}

function showCaseError(message) {
  document.getElementById("case-error").textContent = message || "";
}

function showProgress(title, msg) {
  const prog = document.getElementById("progress-overlay");
  prog.style.display = "flex";
  document.getElementById("progress-title").textContent = title || "Working";
  document.getElementById("progress-msg").textContent = msg || "Please wait…";
  setProgress(0, true);
}

// The allowlist roots belong in the server log, not in a dialog: a refusal is
// enough to explain that the file is out of bounds.
function caseErrorMessage(body, fallback) {
  if (body && body.kind === "forbidden") {
    return "That file is outside the permitted evidence roots.";
  }
  return (body && body.error) || fallback;
}

function hideProgress() {
  document.getElementById("progress-overlay").style.display = "none";
}

function shortId(id) {
  return String(id || "").slice(0, 8);
}

function liveMap(list) {
  const map = {};
  (list || []).forEach((entry) => {
    map[entry.id] = entry;
  });
  return map;
}

function indexAnnotations(list) {
  const map = {};
  (list || []).forEach((a) => {
    map[a.session_id + ":" + a.record_id] = a;
  });
  return map;
}

function annotationFor(ev) {
  if (!ev) return null;
  const sid = ev.session_id || state.selectedSessionId || state.sessionId;
  return state.annotations[sid + ":" + String(ev.record_id)] || null;
}

function labelOf(sid) {
  const hit = state.evidence.find((e) => e.id === sid);
  return hit ? hit.label : "";
}

function fmtWhen(epoch) {
  if (!epoch) return "—";
  return new Date(epoch * 1000).toLocaleString();
}

// ---- Welcome ------------------------------------------------------------

function showWelcome() {
  document.getElementById("workspace").style.display = "none";
  document.getElementById("upload-overlay").style.display = "flex";
  document.getElementById("progress-overlay").style.display = "none";
  showWelcomeView("home");
  loadCases();
}

// The welcome screen has three pages: the two choices, the new-case path form
// and the saved-case list. Keeping them separate gives each page full width.
function showWelcomeView(view) {
  const pages = {
    home: document.getElementById("welcome-home"),
    new: document.getElementById("welcome-new"),
    open: document.getElementById("welcome-open"),
  };
  Object.entries(pages).forEach(([name, el]) => {
    if (el) el.style.display = name === view ? "" : "none";
  });
  if (view === "new") {
    const input = document.getElementById("case-title-input");
    if (input) input.focus();
  }
  if (view === "open") loadCases();
}

async function loadCases() {
  const list = document.getElementById("case-list");
  list.innerHTML = '<div class="case-empty">Loading cases…</div>';
  let body = {};
  try {
    const r = await fetch("/api/cases", { cache: "no-store" });
    body = await r.json();
  } catch (e) {
    list.innerHTML =
      '<div class="case-empty">Cannot reach the server.</div>';
    return;
  }
  const cases = body.cases || [];

  // Resume is opt-in: no automatic parse just because the browser opened.
  const resume = localStorage.getItem(LAST_CASE_KEY);
  const resumeBtn = document.getElementById("resume-case");
  const hit = cases.find((c) => c.case_id === resume);
  if (hit) {
    resumeBtn.style.display = "";
    resumeBtn.textContent = `Resume “${hit.title}”`;
    resumeBtn.onclick = () => openCaseById(hit.case_id);
  } else {
    resumeBtn.style.display = "none";
  }

  list.innerHTML = "";
  if (!cases.length) {
    list.innerHTML = '<div class="case-empty">No cases yet. Create one to begin.</div>';
    return;
  }
  cases.forEach((c) => list.appendChild(caseRow(c)));
}

function caseRow(c) {
  const row = document.createElement("div");
  row.className = "case-row";

  const main = document.createElement("div");
  main.className = "case-row-main";
  main.onclick = () => openCaseById(c.case_id);

  const title = document.createElement("div");
  title.className = "case-row-title";
  title.textContent = c.title;

  const meta = document.createElement("div");
  meta.className = "case-row-meta";
  const labels = (c.evidence_labels || []).join(", ") || "no evidence";
  meta.textContent = `${shortId(c.case_id)} · ${c.evidence_count} evidence · ${labels} · modified ${fmtWhen(c.updated_at)}`;

  main.appendChild(title);
  main.appendChild(meta);
  row.appendChild(main);

  // A ready case needs no badge; parsing and failures do.
  if (c.parse_status && c.parse_status !== "ready") {
    const status = document.createElement("span");
    status.className = "pill pill-" + c.parse_status;
    status.textContent = c.parse_status;
    row.appendChild(status);
  }

  const del = document.createElement("button");
  del.type = "button";
  del.className = "case-row-del";
  del.textContent = "Delete";
  del.title = "Delete this case. Evidence files are never deleted.";
  del.onclick = (e) => {
    e.stopPropagation();
    deleteCaseById(c.case_id, c.title, c.evidence_count);
  };
  row.appendChild(del);
  return row;
}

// ---- Path browser -------------------------------------------------------
// Evidence is referenced by path, so the browser is a read-only folder view
// restricted to the configured evidence roots on the server.

let browseTargetId = null;
let browseCwd = "";
let browseParent = null;

function openBrowse(targetInputId) {
  browseTargetId = targetInputId;
  const input = document.getElementById(targetInputId);
  const start = input && input.value.trim() ? input.value.trim() : "";
  document.getElementById("browse-overlay").classList.add("open");
  loadBrowse(start);
}

function closeBrowse() {
  document.getElementById("browse-overlay").classList.remove("open");
}

function browseReload() {
  loadBrowse(browseCwd);
}

function browseUp() {
  if (browseParent) loadBrowse(browseParent);
  else if (browseCwd) loadBrowse("");
}

async function loadBrowse(path) {
  const list = document.getElementById("browse-list");
  list.innerHTML = '<li class="browse-empty">Loading…</li>';
  let response;
  try {
    response = await fetch(
      `/api/browse?path=${encodeURIComponent(path || "")}`,
      { cache: "no-store" },
    );
  } catch (e) {
    list.innerHTML =
      '<li class="browse-empty">Cannot reach the server.</li>';
    return;
  }
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    // A pasted file path is not a folder: fall back to the roots.
    if (path) return loadBrowse("");
    list.innerHTML = `<li class="browse-empty">${escHtml(body.error || "Cannot read this folder.")}</li>`;
    return;
  }

  browseCwd = body.path || "";
  browseParent = body.parent || null;
  document.getElementById("browse-path").textContent =
    browseCwd || "Evidence roots";
  document.getElementById("browse-up").disabled = !browseParent && !browseCwd;

  const entries = body.entries || [];
  list.innerHTML = "";
  if (!entries.length) {
    list.innerHTML =
      '<li class="browse-empty">No folders or .evtx files here.</li>';
    return;
  }
  entries.forEach((entry) => {
    const li = document.createElement("li");
    li.className = "browse-entry " + (entry.is_dir ? "dir" : "file");
    li.title = entry.path;
    const icon = document.createElement("span");
    icon.className = "browse-icon";
    icon.textContent = entry.is_dir ? "▸" : "▤";
    const name = document.createElement("span");
    name.className = "browse-name";
    name.textContent = entry.name;
    li.appendChild(icon);
    li.appendChild(name);
    li.onclick = () => {
      if (entry.is_dir) loadBrowse(entry.path);
      else selectBrowsedPath(entry.path);
    };
    list.appendChild(li);
  });
}

function selectBrowsedPath(path) {
  const input = browseTargetId && document.getElementById(browseTargetId);
  if (input) input.value = path;
  closeBrowse();
}

// ---- Workspace ----------------------------------------------------------

function enterWorkspace(body, options = {}) {
  state.caseId = body.case_id;
  state.caseTitle = body.title;
  state.caseTimezone = body.timezone || "UTC";
  state.evidence = body.evidence || [];
  state.live = liveMap(body.live);
  state.loaded = {};
  state.annotations = indexAnnotations(body.annotations);
  state.starredCache = {};
  state.savedSearches = body.saved_searches || [];

  const wanted = (body.ui_state && body.ui_state.active_tab) || "";
  state.sessionId = state.evidence.some((e) => e.id === wanted)
    ? wanted
    : (state.evidence[0] && state.evidence[0].id) || null;
  state.viewAll = false;
  document.getElementById("all-evidence").checked = false;
  document.getElementById("event-table").classList.toggle("view-all", false);

  document.getElementById("workspace").style.display = "flex";
  document.getElementById("upload-overlay").style.display = "none";
  document.getElementById("title-file-info").textContent = body.title;
  localStorage.setItem(LAST_CASE_KEY, state.caseId);

  applyTimezoneUi();
  applyTheme(currentTheme());
  resetViewForNewFile();
  renderEvidenceTabs();
  renderRail();
  renderSavedSearches();
  renderNotebook();
  state.pinnedLinks = body.pinned_links || [];
  setView("events");

  if (options.progress) {
    showProgress("Parsing evidence", "Waiting for the parser...");
  }
  startPolling();
}

async function openCaseById(id) {
  showProgress("Opening case", "Verifying evidence hashes...");
  const { ok, body } = await api(`/api/cases/${id}/open`, { method: "POST" });
  if (!ok) {
    hideProgress();
    alert(caseErrorMessage(body, "Could not open the case."));
    loadCases();
    return;
  }
  enterWorkspace(body, { progress: true });
}

async function closeCase() {
  if (!state.caseId) return;
  await flushNoteDraft();
  const id = state.caseId;
  await api(`/api/cases/${id}/close`, { method: "POST" });
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = null;
  state.caseId = null;
  state.caseTitle = null;
  state.sessionId = null;
  state.evidence = [];
  state.live = {};
  state.loaded = {};
  state.selectedEvent = null;
  state.selectedFull = null;
  state.viewAll = false;
  showWelcome();
}

/// Closing never deletes anything, so it asks first and says what is kept.
async function requestCloseCase() {
  if (!state.caseId) return;
  const ok = await askConfirm(
    "Close case",
    `Close “${state.caseTitle}”?\n\nThe case stays saved and can be reopened from Open case. Evidence files are left untouched.`,
    "Close case",
    { danger: false },
  );
  if (ok) closeCase();
}

async function deleteCaseById(id, title, count) {
  const ok = await askConfirm(
    "Delete case",
    `Delete “${title}” with ${count} evidence reference(s)?\n\nThe case is removed. Evidence files stay on disk.`,
    "Delete case",
  );
  if (!ok) return;
  const res = await api(`/api/cases/${id}`, { method: "DELETE" });
  if (!res.ok) {
    alert(res.body.error || "Could not delete the case.");
    return;
  }
  if (state.caseId === id) {
    state.caseId = null;
    document.getElementById("workspace").style.display = "none";
  }
  if (localStorage.getItem(LAST_CASE_KEY) === id) {
    localStorage.removeItem(LAST_CASE_KEY);
  }
  loadCases();
}

function askConfirm(title, text, okLabel, options = {}) {
  return new Promise((resolve) => {
    const overlay = document.getElementById("confirm-overlay");
    const okBtn = document.getElementById("confirm-ok");
    const cancelBtn = document.getElementById("confirm-cancel");
    document.getElementById("confirm-title").textContent = title;
    document.getElementById("confirm-text").textContent = text;
    okBtn.textContent = okLabel || "Delete";
    okBtn.className = "mcp-mini" + (options.danger === false ? "" : " danger");
    overlay.classList.add("open");
    const done = (value) => {
      overlay.classList.remove("open");
      okBtn.onclick = null;
      cancelBtn.onclick = null;
      resolve(value);
    };
    okBtn.onclick = () => done(true);
    cancelBtn.onclick = () => done(false);
  });
}

// ---- Evidence tabs, polling, rail --------------------------------------

let pollTimer = null;

function startPolling() {
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = setInterval(pollLive, 500);
  pollLive();
}

function isPendingStatus(status) {
  return status === "parsing" || status === "pending";
}

function isFailureStatus(status) {
  return !isPendingStatus(status) && status !== "ready";
}

function caseSettled() {
  const live = Object.values(state.live);
  return live.length > 0 && live.every((l) => !isPendingStatus(l.status));
}

async function pollLive() {
  if (!state.caseId) {
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = null;
    return;
  }
  let body;
  try {
    const r = await fetch(`/api/cases/${state.caseId}`, { cache: "no-store" });
    if (!r.ok) return;
    body = await r.json();
  } catch (e) {
    return;
  }
  const nextLive = liveMap(body.live);
  const changed = JSON.stringify(nextLive) !== JSON.stringify(state.live);
  state.live = nextLive;
  if (body.evidence) state.evidence = body.evidence;
  if (changed) {
    renderEvidenceTabs();
    renderRail();
  }

  const active = state.sessionId ? state.live[state.sessionId] : null;
  if (active && isPendingStatus(active.status)) {
    const pct = active.percent != null ? `${active.percent}%` : "";
    document.getElementById("progress-msg").textContent =
      `${labelOf(state.sessionId)} ${pct} ${active.parsed ? "— " + active.parsed.toLocaleString() + " events" : ""}`.trim();
    if (active.percent != null) setProgress(active.percent, false);
  }

  if (
    active &&
    active.status === "ready" &&
    !state.loaded[state.sessionId]
  ) {
    state.loaded[state.sessionId] = true;
    hideProgress();
    if (state.viewAll) {
      await loadOverview();
      await loadEvents();
    } else {
      await activateTabData(state.sessionId);
    }
  }
  if (active && isFailureStatus(active.status) && !state.loaded[state.sessionId]) {
    state.loaded[state.sessionId] = true;
    hideProgress();
    showEvidenceFailure(active.error || `Evidence state: ${active.status}`);
  }

  if (caseSettled()) {
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = null;
    hideProgress();
    if (state.viewAll && !state.loaded.__overview) {
      state.loaded.__overview = true;
      await loadOverview();
      await loadEvents();
    }
  }
}

async function activateTabData(sid) {
  const live = state.live[sid];
  if (!live || live.status !== "ready") {
    if (live && isFailureStatus(live.status)) {
      showEvidenceFailure(live.error || `Evidence state: ${live.status}`);
    }
    return;
  }
  await loadSummary(sid);
  await loadEvents();
}

function showEvidenceFailure(message) {
  document.getElementById("tb-count").textContent = "Evidence unavailable";
  document.getElementById("event-tbody").innerHTML = "";
  document.getElementById("event-table").style.display = "none";
  const empty = document.getElementById("empty-state");
  empty.style.display = "flex";
  empty.textContent = message || "This evidence could not be parsed.";
}

function activateEvidence(id) {
  if (!id) return;
  if (id === state.sessionId && !state.viewAll) return;
  flushNoteDraft();
  state.sessionId = id;
  state.page = 1;
  state.selectedEvent = null;
  state.selectedFull = null;
  state.selectedSessionId = null;
  state.selectedLabel = "";
  document.getElementById("note-strip").style.display = "none";
  document.getElementById("detail-content").innerHTML =
    '<div style="color:var(--text-dim);font-size:12px;margin-top:8px;">Select an event to inspect it.</div>';
  renderEvidenceTabs();
  persistUiState();
  if (state.view !== "events") refreshActiveView();

  if (state.viewAll) {
    loadOverview();
    loadEvents();
    return;
  }

  const live = state.live[id];
  if (live && live.status === "ready") {
    state.loaded[id] = true;
    activateTabData(id);
  } else if (live && isFailureStatus(live.status)) {
    state.loaded[id] = true;
    showEvidenceFailure(live.error || `Evidence state: ${live.status}`);
  } else {
    state.loaded[id] = false;
    showProgress("Parsing evidence", "Waiting for the parser...");
    startPolling();
  }
}

function cycleEvidence(step) {
  if (!state.evidence.length) return;
  const current = state.evidence.findIndex((e) => e.id === state.sessionId);
  const next =
    (current + step + state.evidence.length) % state.evidence.length;
  if (state.viewAll) setViewAll(false);
  activateEvidence(state.evidence[next].id);
}

// Evidence lives only in the right rail now; this keeps the active marker in
// sync without rebuilding the list.
function renderEvidenceTabs() {
  document.querySelectorAll("#rail-evidence .rail-ev").forEach((item) => {
    const active =
      !state.viewAll && item.dataset.sid === state.sessionId;
    item.classList.toggle("active", active);
  });
  const all = document.getElementById("all-evidence");
  if (all) all.checked = state.viewAll;
}

function renderRail() {
  document.getElementById("rail-case-id").textContent = shortId(state.caseId);
  const list = document.getElementById("rail-evidence");
  list.innerHTML = "";
  state.evidence.forEach((ev) => {
    const live = state.live[ev.id] || {};
    const status = live.status || ev.parse.status || "pending";
    const li = document.createElement("li");
    li.className = "rail-ev";
    li.dataset.sid = ev.id;
    if (ev.id === state.sessionId && !state.viewAll) li.classList.add("active");
    li.title = ev.path;

    const top = document.createElement("div");
    top.className = "rail-ev-top";
    const name = document.createElement("span");
    name.className = "rail-ev-name";
    name.textContent = ev.label;
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "rail-ev-remove";
    remove.textContent = "×";
    remove.title = "Remove this evidence reference (the file stays on disk)";
    remove.onclick = (e) => {
      e.stopPropagation();
      removeEvidence(ev.id, ev.label);
    };
    top.appendChild(name);
    // "ready" is the normal state; only a problem needs a badge.
    if (status !== "ready") {
      const pill = document.createElement("span");
      pill.className = "pill pill-" + status;
      pill.textContent = status;
      top.appendChild(pill);
    }
    top.appendChild(remove);

    const meta = document.createElement("div");
    meta.className = "rail-ev-meta";
    const events =
      status === "ready"
        ? (live.total || ev.parse.events || 0).toLocaleString() + " events"
        : status === "parsing"
          ? (live.percent != null ? live.percent + "%" : "parsing")
          : status;
    meta.textContent = `${events} · ${(ev.sha256 || "").slice(0, 12)}…`;

    const host = document.createElement("div");
    host.className = "rail-ev-path";
    host.textContent = ev.original_name || ev.path;

    li.appendChild(top);
    li.appendChild(meta);
    li.appendChild(host);
    li.onclick = () => {
      if (state.viewAll) setViewAll(false);
      activateEvidence(ev.id);
    };
    list.appendChild(li);
  });
}

function openAddEvidence() {
  if (!state.caseId) return;
  document.getElementById("add-evidence-error").textContent = "";
  document.getElementById("add-evidence-path").value = "";
  document.getElementById("add-evidence-overlay").classList.add("open");
  document.getElementById("add-evidence-path").focus();
}

function closeAddEvidence() {
  document.getElementById("add-evidence-overlay").classList.remove("open");
}

async function addEvidence() {
  const err = document.getElementById("add-evidence-error");
  const button = document.getElementById("add-evidence-run");
  const path = document.getElementById("add-evidence-path").value.trim();
  if (!path) {
    err.textContent = "Enter the path of an .evtx file.";
    return;
  }
  button.disabled = true;
  err.textContent = "Validating and hashing…";
  const { ok, body } = await api(`/api/cases/${state.caseId}/evidence`, {
    method: "POST",
    body: JSON.stringify({ path, label: "" }),
  });
  button.disabled = false;
  if (!ok) {
    err.textContent = caseErrorMessage(body, "Could not add this evidence.");
    return;
  }
  err.textContent = "";
  closeAddEvidence();
  document.getElementById("add-evidence-path").value = "";

  state.evidence = body.evidence || state.evidence;
  state.live = liveMap(body.live);
  state.annotations = indexAnnotations(body.annotations);
  const added = state.evidence[state.evidence.length - 1];
  if (added) {
    state.sessionId = added.id;
    state.loaded[added.id] = false;
    renderEvidenceTabs();
    renderRail();
    showProgress(`Parsing ${added.label}`, "Starting parser...");
    startPolling();
  }
}

async function removeEvidence(id, label) {
  const ok = await askConfirm(
    "Remove evidence",
    `Remove “${label}” from this case?\n\nThe file stays on disk.`,
    "Remove",
  );
  if (!ok) return;
  if (state.caseId === null) return;
  const res = await api(`/api/cases/${state.caseId}/evidence/${id}`, {
    method: "DELETE",
  });
  if (!res.ok) {
    alert(res.body.error || "Could not remove the evidence.");
    return;
  }
  const caseBody = res.body.case || {};
  state.evidence = caseBody.evidence || [];
  state.live = liveMap(caseBody.live);
  state.annotations = indexAnnotations(caseBody.annotations);
  if (state.sessionId === id) {
    state.sessionId = (state.evidence[0] && state.evidence[0].id) || null;
    state.loaded[state.sessionId] = false;
  }
  if (!state.evidence.length) {
    closeCase();
    return;
  }
  renderEvidenceTabs();
  renderRail();
  startPolling();
  activateEvidence(state.sessionId);
}

function setViewAll(on) {
  state.viewAll = !!on;
  document.getElementById("all-evidence").checked = state.viewAll;
  state.page = 1;
  if (!state.evidence.length) return;
  if (state.viewAll) {
    loadOverview();
    loadEvents();
  } else if (state.sessionId) {
    loadSummary(state.sessionId);
    loadEvents();
  }
  renderEvidenceTabs();
  if (state.view !== "events") refreshActiveView();
}

let uiStateTimer = null;
function persistUiState() {
  if (!state.caseId || !state.sessionId) return;
  clearTimeout(uiStateTimer);
  uiStateTimer = setTimeout(() => {
    api(`/api/cases/${state.caseId}`, {
      method: "PUT",
      body: JSON.stringify({
        ui_state: {
          open_tabs: state.evidence.map((e) => e.id),
          active_tab: state.sessionId,
        },
      }),
    });
  }, 600);
}

function setProgress(pct, indeterminate) {
  const fill = document.getElementById("progress-fill");
  const label = document.getElementById("progress-pct");
  if (indeterminate) {
    fill.classList.add("indeterminate");
    label.textContent = "...";
    return;
  }
  fill.classList.remove("indeterminate");
  const v = Math.max(0, Math.min(100, Math.round(pct)));
  fill.style.width = v + "%";
  label.textContent = v + "%";
}

// No upload: the server only gets the path, validates it against the evidence
// roots, hashes the file and starts the parse.
async function createCase() {
  const title = document.getElementById("case-title-input").value.trim();
  const path = document.getElementById("case-path-input").value.trim();
  if (!title) return showCaseError("Enter a case name.");
  if (!path) return showCaseError("Select or enter an .evtx file.");
  showCaseError("");
  showProgress("Opening case", "Validating and hashing the evidence…");

  const { ok, body } = await api("/api/cases", {
    method: "POST",
    body: JSON.stringify({ title, path }),
  });

  if (!ok) {
    hideProgress();
    showCaseError(caseErrorMessage(body, "Could not open the case."));
    return;
  }

  const evidence = (body.evidence || [])[0];
  if (!evidence) {
    hideProgress();
    showCaseError("The case has no evidence.");
    return;
  }

  document.getElementById("case-title-input").value = "";
  document.getElementById("case-path-input").value = "";
  enterWorkspace(body, { progress: true });
}

function resetViewForNewFile() {
  state.page = 1;
  state.totalPages = 1;
  state.totalFiltered = 0;
  state.search = "";
  state.query = null;
  state.levelFilter = [];
  state.noLevels = false;
  state.eidFilter = "";
  state.srcFilter = "";
  state.notableOnly = false;
  state.timeFrom = null;
  state.timeTo = null;
  state.selectedEvent = null;
  state.selectedFull = null;
  state.logonSessions = null;
  state.allEvents = [];
  state.timeline = null;
  state.activeTab = "general";

  document.getElementById("search-input").value = "";
  document.querySelectorAll(".lvl-check").forEach((c) => {
    c.checked = true;
  });
  document.getElementById("eid-filter").value = "";
  document.getElementById("src-filter").value = "";
  document.getElementById("notable-filter").checked = false;
  updateFilterClearButtons();
  document.getElementById("event-tbody").innerHTML = "";
  document.getElementById("query-chips").innerHTML = "";
  document.getElementById("query-chips").style.display = "none";
  document.getElementById("tb-count").textContent = "— events";
  document.getElementById("sv-errors-stat").style.display = "none";
  document.getElementById("detail-content").innerHTML =
    '<div style="color:var(--text-dim);font-size:12px;margin-top:8px;">Select an event to inspect it.</div>';
  state.logonSessions = null;
  state.logonSessionsSid = null;
  document.getElementById("sessions-body").innerHTML = "";
  document
    .querySelectorAll(".dtab")
    .forEach((t, i) => t.classList.toggle("active", i === 0));

  document
    .getElementById("event-table-wrap")
    .classList.remove("is-loading");
  sortCol = "";
  sortDir = 1;
  updateSortIndicators();

  hideSuggestions();
  resetTimeRangeUI();
}


function writeStats(j) {
  const parseErrors = j.errors || 0;
  document.getElementById("sv-errors").textContent =
    parseErrors.toLocaleString();
  document.getElementById("sv-errors-stat").style.display =
    parseErrors > 0 ? "" : "none";
  const counts = j.level_counts || {};
  document.getElementById("sv-total").textContent = (
    j.total || 0
  ).toLocaleString();
  document.getElementById("sv-crit").textContent = (
    counts["Critical"] || 0
  ).toLocaleString();
  document.getElementById("sv-err").textContent = (
    counts["Error"] || 0
  ).toLocaleString();
  document.getElementById("sv-warn").textContent = (
    counts["Warning"] || 0
  ).toLocaleString();
  document.getElementById("sv-info").textContent = (
    counts["Information"] || 0
  ).toLocaleString();
}

// The merged view of every ready evidence: totals, levels, one timeline.
async function loadOverview() {
  if (!state.caseId) return;
  const r = await fetch(`/api/cases/${state.caseId}/overview`, {
    cache: "no-store",
  });
  if (!r.ok) return;
  const j = await r.json();
  state.summaryData = j;
  writeStats(j);
  resetTimeRangeUI();
  renderTimeline(j.timeline);
}

async function loadSummary(sid) {
  const r = await fetch(`/summary/${sid}`);
  if (!r.ok) return;
  const j = await r.json();
  state.summaryData = j;

  writeStats(j);

  // New file: drop any previous time range, then draw the histogram
  resetTimeRangeUI();
  renderTimeline(j.timeline);

  // Top sources (horizontal bars)
  const ul = document.getElementById("top-sources-list");
  ul.innerHTML = "";
  const maxSrc = Math.max(1, ...j.top_sources.map(([, c]) => c));
  j.top_sources.forEach(([src, cnt]) => {
    const li = document.createElement("li");
    const shortSrc = shortSource(src);
    li.innerHTML =
      `<span class="src-bar" style="width:${((cnt / maxSrc) * 100).toFixed(1)}%"></span>` +
      `<span class="src-name" title="${escHtml(src)}">${escHtml(shortSrc)}</span>` +
      `<span class="src-cnt">${cnt.toLocaleString()}</span>`;
    li.onclick = () => {
      document.getElementById("src-filter").value = shortSrc;
      applyFilters();
    };
    ul.appendChild(li);
  });
  document.getElementById("top-sources-section").style.display = "";

  // Top event IDs (horizontal bars, with known descriptions)
  const eul = document.getElementById("top-events-list");
  eul.innerHTML = "";
  const topIds = j.top_event_ids || [];
  const maxEid = Math.max(1, ...topIds.map((x) => x.count));
  topIds.forEach((item) => {
    const li = document.createElement("li");
    const label = item.label ? ` · ${item.label}` : "";
    li.innerHTML =
      `<span class="src-bar" style="width:${((item.count / maxEid) * 100).toFixed(1)}%"></span>` +
      `<span class="src-name" title="${escHtml(item.id + label)}">${item.id}${escHtml(label)}</span>` +
      `<span class="src-cnt">${item.count.toLocaleString()}</span>`;
    li.onclick = () => {
      document.getElementById("eid-filter").value = item.id;
      applyFilters();
    };
    eul.appendChild(li);
  });
  document.getElementById("top-events-section").style.display = "";
}

// TIMELINE
function tzIsLocal() {
  return String(state.caseTimezone || "").startsWith("local");
}

function fmtClock(epoch) {
  return new Intl.DateTimeFormat(undefined, {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).format(new Date(epoch * 1000));
}

function fmtTs(epoch) {
  if (epoch == null) return "";
  if (tzIsLocal()) return fmtClock(epoch) + " LOCAL";
  return (
    new Date(epoch * 1000).toISOString().slice(0, 19).replace("T", " ") +
    " UTC"
  );
}

function fmtRowTime(ev) {
  if (tzIsLocal() && ev.ts != null) return fmtClock(ev.ts);
  return ev.time;
}

function renderTimeline(tl) {
  state.timeline = tl || null;
  const bars = document.getElementById("tl-bars");
  bars.innerHTML = "";

  if (!tl || !tl.buckets || !tl.buckets.length) {
    applyVolumeVisibility();
    return;
  }

  const max = Math.max(...tl.buckets.map((b) => b.total), 1);
  tl.buckets.forEach((b) => {
    const col = document.createElement("div");
    col.className = "tl-bucket";

    const neutral = (b.info || 0) + (b.verb || 0);
    const segs = [
      ["seg-neutral", neutral],
      ["seg-warn", b.warn || 0],
      ["seg-err", b.err || 0],
      ["seg-crit", b.crit || 0],
    ];
    segs.forEach(([cls, v]) => {
      if (!v) return;
      const seg = document.createElement("div");
      seg.className = "tl-seg " + cls;
      seg.style.height = (v / max) * 100 + "%";
      seg.style.minHeight = "1px";
      col.appendChild(seg);
    });

    col.setAttribute(
      "aria-label",
      `${fmtTs(b.t)} — ${fmtTs(b.t + tl.bucket)}: ${b.total} events`,
    );
    bars.appendChild(col);
  });

  applyVolumeVisibility();
  hideHover();
}

function updateTimeRangeUI() {
  const rangeEl = document.getElementById("tl-range");
  const resetEl = document.getElementById("tl-reset");

  if (state.timeFrom != null && state.timeTo != null) {
    rangeEl.textContent = `${fmtTs(state.timeFrom)} → ${fmtTs(state.timeTo)}`;
    resetEl.style.display = "";
    const tl = state.timeline;
    if (tl && tl.end > tl.start) {
      const span = tl.end - tl.start;
      drawSelection(
        (state.timeFrom - tl.start) / span,
        (state.timeTo - tl.start) / span,
      );
    }
  } else {
    rangeEl.textContent = "";
    resetEl.style.display = "none";
    tlSelection.style.display = "none";
  }
  syncRangeBar();
}

function resetTimeRangeUI() {
  state.timeFrom = null;
  state.timeTo = null;
  updateTimeRangeUI();
}

function clearTimeRange() {
  resetTimeRangeUI();
  state.page = 1;
  loadEvents();
}

// timeline brush + hover readout
const timelineEl = document.getElementById("timeline");
const tlSelection = document.getElementById("tl-selection");
const tlCursor = document.getElementById("tl-cursor");
const tlTip = document.getElementById("tl-tip");
let brushStartRatio = null;
let hoverBucketIdx = -1;
let hoverTipW = 160;
let hoverTipH = 22;

function tlRatio(clientX) {
  const rect = timelineEl.getBoundingClientRect();
  if (!rect.width) return 0;
  return Math.max(0, Math.min(1, (clientX - rect.left) / rect.width));
}

function drawSelection(a, b) {
  const lo = Math.max(0, Math.min(1, Math.min(a, b)));
  const hi = Math.max(0, Math.min(1, Math.max(a, b)));
  tlSelection.style.display = "block";
  tlSelection.style.left = lo * 100 + "%";
  tlSelection.style.width = (hi - lo) * 100 + "%";
}

function bucketIndexAt(clientX) {
  const tl = state.timeline;
  if (!tl || !tl.buckets || !tl.buckets.length) return -1;
  const rect = timelineEl.getBoundingClientRect();
  if (!rect.width) return -1;
  const r = Math.max(
    0,
    Math.min(0.999999, (clientX - rect.left) / rect.width),
  );
  return Math.min(
    tl.buckets.length - 1,
    Math.floor(r * tl.buckets.length),
  );
}

function showHover(clientX) {
  const tl = state.timeline;
  const idx = bucketIndexAt(clientX);
  if (!tl || idx < 0) {
    hideHover();
    return;
  }

  const rect = timelineEl.getBoundingClientRect();
  const x = Math.max(0, Math.min(rect.width, clientX - rect.left));

  // Only touch the DOM when the bucket changes; positioning is one style write.
  if (idx !== hoverBucketIdx) {
    hoverBucketIdx = idx;
    const b = tl.buckets[idx];
    tlTip.innerHTML =
      `<span class="tl-tip-when">${fmtTs(b.t)} — ${fmtTs(b.t + tl.bucket)}</span>` +
      `<span class="tl-tip-total">${b.total.toLocaleString()} events</span>`;
    tlTip.style.display = "block";
    hoverTipW = tlTip.offsetWidth || 160;
    hoverTipH = tlTip.offsetHeight || 22;
  }

  tlTip.style.display = "block";
  tlCursor.style.display = "block";
  tlCursor.style.transform = `translateX(${x}px)`;
  const tipLeft = Math.max(
    4,
    Math.min(
      window.innerWidth - hoverTipW - 4,
      rect.left + x - hoverTipW / 2,
    ),
  );
  // Above the cursor (and the strip), clamped so it never leaves the viewport.
  const tipTop = Math.max(4, rect.top - hoverTipH - 8);
  tlTip.style.transform = `translate(${tipLeft}px, ${tipTop}px)`;
}

function hideHover() {
  hoverBucketIdx = -1;
  if (tlTip) tlTip.style.display = "none";
  if (tlCursor) tlCursor.style.display = "none";
}

// A native drag on the histogram steals the pointer and shows a ghost image.
timelineEl.addEventListener("dragstart", (e) => e.preventDefault());

timelineEl.addEventListener("pointerdown", (e) => {
  if (!state.timeline || e.button !== 0) return;
  e.preventDefault();
  hideHover();
  brushStartRatio = tlRatio(e.clientX);
  timelineEl.classList.add("brushing");
  timelineEl.setPointerCapture(e.pointerId);
  drawSelection(brushStartRatio, brushStartRatio);
});

timelineEl.addEventListener("pointermove", (e) => {
  if (brushStartRatio !== null) {
    drawSelection(brushStartRatio, tlRatio(e.clientX));
    return;
  }
  showHover(e.clientX);
});

timelineEl.addEventListener("pointerleave", () => {
  if (brushStartRatio === null) hideHover();
});

timelineEl.addEventListener("pointerup", (e) => {
  if (brushStartRatio === null) return;
  const endRatio = tlRatio(e.clientX);
  const lo = Math.min(brushStartRatio, endRatio);
  const hi = Math.max(brushStartRatio, endRatio);
  brushStartRatio = null;
  timelineEl.classList.remove("brushing");
  hideHover();

  if (hi - lo < 0.005) {
    clearTimeRange();
    return;
  }

  const tl = state.timeline;
  const span = tl.end - tl.start;
  state.timeFrom = Math.floor(tl.start + lo * span);
  state.timeTo = Math.ceil(tl.start + hi * span);
  updateTimeRangeUI();
  state.page = 1;
  loadEvents();
});

timelineEl.addEventListener("pointercancel", () => {
  brushStartRatio = null;
  timelineEl.classList.remove("brushing");
  hideHover();
});

// EVENTS LOAD
let eventsReqSeq = 0;
let eventsAbortCtrl = null;

function buildEventParams() {
  const qf = state.query ? state.query.filters : null;
  const eventIds =
    qf && qf.event_ids.length ? qf.event_ids.join(",") : state.eidFilter;
  const sources =
    qf && qf.sources.length ? qf.sources.join(",") : state.srcFilter;
  const notable =
    state.query && state.query.notable !== null
      ? state.query.notable
      : state.notableOnly;

  let levelParam = "";
  if (qf && qf.levels.length) levelParam = qf.levels.join(",");
  else if (state.noLevels) levelParam = "__none__";
  else levelParam = state.levelFilter.join(",");

  const params = new URLSearchParams({
    page: state.page,
    per_page: state.perPage,
    search: state.search,
    level: levelParam,
    event_id: eventIds,
    source: sources,
    notable: notable ? "1" : "0",
  });

  if (qf) {
    if (qf.computers.length)
      params.set("computer", qf.computers.join(","));
    if (qf.channels.length) params.set("channel", qf.channels.join(","));
    if (qf.users.length) params.set("user", qf.users.join(","));
    if (qf.ips.length) params.set("ip", qf.ips.join(","));
  }

  if (state.timeFrom != null && state.timeTo != null) {
    params.set("from", state.timeFrom);
    params.set("to", state.timeTo);
  }

  if (sortCol) {
    params.set("sort", sortCol);
    params.set("dir", sortDir === 1 ? "asc" : "desc");
  }

  if (state.focusRecord) {
    params.set("focus_record", String(state.focusRecord.rid));
    if (state.focusRecord.sid)
      params.set("focus_session", String(state.focusRecord.sid));
  }

  return params;
}

async function loadEvents() {
  if (!state.sessionId && !state.viewAll) return;
  if (state.viewAll && !state.caseId) return;

  const params = buildEventParams();
  const url = state.viewAll
    ? `/api/cases/${state.caseId}/events?${params}`
    : `/events/${state.sessionId}?${params}`;

  const tableWrap = document.getElementById("event-table-wrap");
  tableWrap.classList.add("is-loading");
  document.getElementById("tb-count").textContent = "Loading…";

  // Discard stale responses: abort the previous request and ignore out-of-order replies.
  const seq = ++eventsReqSeq;
  if (eventsAbortCtrl) eventsAbortCtrl.abort();
  const ctrl = new AbortController();
  eventsAbortCtrl = ctrl;

  let j;
  try {
    const r = await fetch(url, { signal: ctrl.signal });
    j = await r.json();
    if (!r.ok || !Array.isArray(j.events)) {
      tableWrap.classList.remove("is-loading");
      document.getElementById("tb-count").textContent =
        j.error || "Session unavailable — reopen the file";
      return;
    }
  } catch (e) {
    if (ctrl.signal.aborted || seq !== eventsReqSeq) return;
    tableWrap.classList.remove("is-loading");
    document.getElementById("tb-count").textContent =
      "Failed to load events";
    return;
  }
  if (seq !== eventsReqSeq) return;

  tableWrap.classList.remove("is-loading");
  state.totalFiltered = j.total;
  state.totalPages = j.pages || 1;
  state.allEvents = j.events;

  renderTable(j.events);
  updatePagination();
  document.getElementById("tb-count").textContent =
    `${j.total.toLocaleString()} events`;

  const tbl = document.getElementById("event-table");
  tbl.classList.toggle("view-all", state.viewAll);
  const empty = document.getElementById("empty-state");
  if (j.events.length === 0) {
    tbl.style.display = "none";
    empty.style.display = "flex";
  } else {
    tbl.style.display = "";
    empty.style.display = "none";
  }
}

function renderTable(events) {
  const tbody = document.getElementById("event-tbody");
  tbody.innerHTML = "";
  events.forEach((ev) => {
    const tr = document.createElement("tr");
    tr.dataset.level = ev.level;
    tr.dataset.recordId = String(ev.record_id);
    tr.dataset.sessionId = ev.session_id || state.sessionId || "";
    if (ev.notable) tr.classList.add("notable");
    const rowSid = ev.session_id || state.sessionId;
    const starred = state.annotations[rowSid + ":" + String(ev.record_id)]
      ? "<span class=\"star-mark\" title=\"Starred\">★</span>"
      : "";
    tr.innerHTML = `
<td><span class="lvl lvl-${ev.level}"><span class="lvl-dot lvl-dot-${ev.level}"></span>${ev.level}</span></td>
<td class="c-evidence" title="${escHtml(ev.label || "")}">${escHtml(ev.label || "")}</td>
<td><span class="eid-val">${ev.event_id}</span></td>
<td class="c-time">${fmtRowTime(ev)}</td>
<td class="c-source" title="${escHtml(ev.source)}">${escHtml(shortSource(ev.source))}</td>
<td data-col-cell="computer" class="c-computer" title="${escHtml(ev.computer || "")}">${escHtml(ev.computer || "—")}</td>
<td data-col-cell="channel" class="c-channel" title="${escHtml(ev.channel || "")}">${escHtml(ev.channel || "—")}</td>
<td class="c-message" title="${escHtml(ev.message)}">${starred}${escHtml(ev.message)}</td>
    `;
    tr.onclick = () => selectEvent(ev, tr);
    tbody.appendChild(tr);
  });
}

function shortSource(s) {
  if (!s) return "—";
  const parts = s.split("-");
  return parts.length > 2 ? parts.slice(-2).join("-") : s;
}

function escHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

// DETAIL
async function selectEvent(ev, tr) {
  await flushNoteDraft();
  // highlight row
  document
    .querySelectorAll("#event-tbody tr")
    .forEach((r) => r.classList.remove("selected"));
  tr.classList.add("selected");
  state.selectedEvent = ev;
  state.selectedSessionId = ev.session_id || state.sessionId;
  state.selectedLabel = ev.label || labelOf(state.selectedSessionId);

  // fetch full detail from the evidence the row came from
  const r = await fetch(
    `/event_detail/${state.selectedSessionId}/${ev.record_id}`,
  );
  const full = r.ok ? await r.json() : ev;
  state.selectedFull = full;
  renderDetail(full);
  renderNoteStrip();
}

function switchTab(e, tab) {
  state.activeTab = tab;
  document
    .querySelectorAll(".dtab")
    .forEach((t) => t.classList.remove("active"));
  if (e && e.currentTarget) e.currentTarget.classList.add("active");
  if (state.selectedFull) renderDetail(state.selectedFull);
}

// ---- pivots: turn a detail value into a filter or a time window ----
const USER_PIVOT_KEYS = new Set(["targetusername", "subjectusername"]);
const IP_PIVOT_KEYS = new Set([
  "ipaddress",
  "sourceip",
  "destinationip",
  "clientaddress",
]);

function pivotBtn(token, label) {
  return (
    `<button type="button" class="pivot-btn" data-pivot="${escHtml(token)}" ` +
    `title="Pivot: ${escHtml(token)}">${label}</button>`
  );
}

function timePivotBtn(minutes) {
  return (
    `<button type="button" class="pivot-btn" data-pivot-minutes="${minutes}" ` +
    `title="Show events within ±${minutes} minutes of this event">±${minutes}m</button>`
  );
}

function dataPivot(key, value) {
  if (!value || value === "-") return "";
  const lk = key.toLowerCase();
  if (USER_PIVOT_KEYS.has(lk)) return pivotBtn(`user:"${value}"`, "user");
  if (IP_PIVOT_KEYS.has(lk)) return pivotBtn(`ip:"${value}"`, "ip");
  if (lk === "workstationname") return pivotBtn(`"${value}"`, "search");
  return "";
}

function pivotQuery(token) {
  const input = document.getElementById("search-input");
  if (input.value.includes(token)) return;
  input.value = (input.value.trim() + " " + token).trim();
  hideSuggestions();
  applyQuery();
}

function pivotTimeRange(minutes) {
  const ev = state.selectedFull || state.selectedEvent;
  if (!ev || ev.ts == null) return;
  state.timeFrom = ev.ts - minutes * 60;
  state.timeTo = ev.ts + minutes * 60;
  state.page = 1;
  updateTimeRangeUI();
  loadEvents();
}

document
  .getElementById("detail-content")
  .addEventListener("click", (e) => {
    const btn = e.target.closest("[data-pivot], [data-pivot-minutes]");
    if (!btn) return;
    if (btn.dataset.pivotMinutes) {
      pivotTimeRange(Number(btn.dataset.pivotMinutes));
      return;
    }
    pivotQuery(btn.dataset.pivot);
  });

// Logon session rows open the 4624 record that started the session.
document
  .getElementById("sessions-body")
  .addEventListener("click", (e) => {
    const row = e.target.closest("[data-record-id]");
    if (!row) return;
    jumpToRecord(state.sessionId, row.dataset.recordId);
  });

document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape") return;
  if (document.getElementById("browse-overlay").classList.contains("open")) {
    closeBrowse();
    return;
  }
  if (
    document.getElementById("add-evidence-overlay").classList.contains("open")
  ) {
    closeAddEvidence();
    return;
  }
  if (document.getElementById("goto-overlay").classList.contains("open")) {
    closeGotoPage();
    return;
  }
  if (document.getElementById("export-overlay").classList.contains("open")) {
    closeExportPanel();
    return;
  }
  if (
    !state.caseId &&
    document.getElementById("welcome-home").style.display === "none"
  ) {
    showWelcomeView("home");
  }
});

document
  .getElementById("export-overlay")
  .addEventListener("click", (e) => {
    if (e.target.id === "export-overlay") closeExportPanel();
  });

document
  .getElementById("browse-overlay")
  .addEventListener("click", (e) => {
    if (e.target.id === "browse-overlay") closeBrowse();
  });

document
  .getElementById("add-evidence-overlay")
  .addEventListener("click", (e) => {
    if (e.target.id === "add-evidence-overlay") closeAddEvidence();
  });

function renderDetail(ev) {
  const dc = document.getElementById("detail-content");
  if (state.activeTab === "general") {
    const notableBadge = ev.notable
      ? `<span class="notable-badge">NOTABLE</span>`
      : "";
    let dataRows = "";
    if (ev.data && Object.keys(ev.data).length > 0) {
      dataRows =
        `<div class="data-table">` +
        Object.entries(ev.data)
          .map(
            ([k, v]) =>
              `<div class="data-table-row"><div class="data-key">${escHtml(k)}</div><div class="data-val">${escHtml(v || "—")}${dataPivot(k, v)}</div></div>`,
          )
          .join("") +
        `</div>`;
    }
    const eidPivot = ev.event_id
      ? pivotBtn(`event_id:${ev.event_id}`, "filter")
      : "";
    const timePivot =
      ev.ts != null ? timePivotBtn(5) + timePivotBtn(30) : "";
    dc.innerHTML = `<div class="detail-general">
<div class="field-row"><span class="field-key">Event ID</span><span class="field-val">${ev.event_id}${notableBadge} ${eidPivot}</span></div>
<div class="field-row"><span class="field-key">Level</span><span class="field-val">${ev.level}</span></div>
<div class="field-row"><span class="field-key">Date and Time (${tzIsLocal() ? "local" : "UTC"})</span><span class="field-val">${fmtRowTime(ev)} ${timePivot}</span></div>
<div class="field-row"><span class="field-key">Source</span><span class="field-val">${escHtml(ev.source)} ${ev.source ? pivotBtn(`source:"${ev.source}"`, "filter") : ""}</span></div>
<div class="field-row"><span class="field-key">Channel</span><span class="field-val">${escHtml(ev.channel || "—")} ${ev.channel ? pivotBtn(`channel:"${ev.channel}"`, "filter") : ""}</span></div>
<div class="field-row"><span class="field-key">Computer</span><span class="field-val">${escHtml(ev.computer || "—")} ${ev.computer ? pivotBtn(`computer:"${ev.computer}"`, "filter") : ""}</span></div>
<div class="field-row"><span class="field-key">Task Category</span><span class="field-val">${escHtml(ev.task || "—")}</span></div>
${state.selectedLabel ? `<div class="field-row"><span class="field-key">Evidence</span><span class="field-val">${escHtml(state.selectedLabel)}</span></div>` : ""}
<div class="field-row"><span class="field-key">Record ID</span><span class="field-val">${ev.record_id || "—"}</span></div>
<div class="field-row"><span class="field-key">Message</span><span class="field-val">${escHtml(ev.message)}</span></div>
${dataRows ? `<div class="field-row" style="align-items:start"><span class="field-key">Event Data</span><span class="field-val">${dataRows}</span></div>` : ""}
    </div>`;
  } else {
    const raw = ev.raw_xml || "XML not available";
    dc.innerHTML = `<div id="xml-view">${syntaxXml(raw)}</div>`;
  }
}

// ---- 4624 / 4634 logon session correlation ----
function fmtDuration(sec) {
  const s = Math.max(0, Math.round(sec || 0));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  if (h) return `${h}h ${m}m`;
  if (m) return `${m}m ${r}s`;
  return `${r}s`;
}

function loadLogonSessions(force) {
  const dc = document.getElementById("sessions-body");
  const status = document.getElementById("sessions-status");
  const scope = document.getElementById("sessions-scope");
  const sid = state.sessionId;
  if (!sid) {
    if (scope) scope.textContent = "";
    if (status) status.textContent = "";
    dc.innerHTML =
      '<div class="view-note">Select an evidence file to build logon sessions.</div>';
    return;
  }
  if (scope) scope.textContent = labelOf(sid);
  if (!force && state.logonSessions && state.logonSessionsSid === sid) {
    renderLogonSessions(state.logonSessions);
    return;
  }

  if (status) status.textContent = "Building…";
  dc.innerHTML =
    '<div class="detail-empty">Pairing 4624 logons with 4634 logoffs…</div>';
  fetch(`/logon_sessions/${sid}`)
    .then(async (r) => {
      // A server started before this route existed answers with an HTML 404;
      // parse as text first so that shows a real message, not a JSON.parse error.
      const body = await r.text();
      let j;
      try {
        j = JSON.parse(body);
      } catch (e) {
        throw new Error(
          "the server did not return JSON — restart it (Ctrl+C, then ./run.sh)",
        );
      }
      if (!r.ok) throw new Error(j.error || "Sessions unavailable");
      return j;
    })
    .then((j) => {
      if (state.sessionId !== sid) return;
      state.logonSessions = j;
      state.logonSessionsSid = sid;
      if (status) status.textContent = "";
      renderLogonSessions(j);
    })
    .catch((err) => {
      if (status) status.textContent = "";
      dc.innerHTML = `<div class="detail-empty">Could not load logon sessions: ${escHtml(err.message)}</div>`;
    });
}

function renderLogonSessions(j) {
  const dc = document.getElementById("sessions-body");
  const list = j.sessions || [];
  const summary =
    `${(j.paired || 0).toLocaleString()} paired · ${(j.open || 0).toLocaleString()} still open` +
    (j.truncated ? " · showing latest 1,000" : "");

  if (!list.length) {
    dc.innerHTML =
      `<div class="sess-summary">${summary}</div>` +
      '<div class="detail-empty">No 4624/4634 pairs found. Logoff events may be missing or use a different logon ID.</div>';
    return;
  }

  const rows = list
    .map((s) => {
      const user = escHtml(s.user || "—");
      return (
        `<tr class="sess-row" data-record-id="${escHtml(String(s.record_id))}" title="Open the 4624 logon record">` +
        `<td>${user}</td>` +
        `<td>${escHtml(s.logon_id)}</td>` +
        `<td>${escHtml(s.logon_type || "—")}</td>` +
        `<td>${escHtml(s.computer || "—")}</td>` +
        `<td>${escHtml(s.ip || "—")}</td>` +
        `<td>${escHtml(s.start_time || "—")}</td>` +
        `<td>${escHtml(s.end_time || "—")}</td>` +
        `<td>${fmtDuration(s.duration)}</td>` +
        "</tr>"
      );
    })
    .join("");

  dc.innerHTML =
    `<div class="sess-summary">${summary} · click a row to open its 4624 logon record</div>` +
    '<div class="sess-wrap"><table class="sess-table"><thead><tr>' +
    "<th>User</th><th>Logon ID</th><th>Type</th><th>Computer</th><th>IP</th>" +
    "<th>Logon (UTC)</th><th>Logoff (UTC)</th><th>Duration</th>" +
    `</tr></thead><tbody>${rows}</tbody></table></div>`;
}

function syntaxXml(xml) {
  return escHtml(xml)
    .replace(/(&lt;\/?[\w:]+)/g, '<span class="xml-tag">$1</span>')
    .replace(/(&gt;)/g, '<span class="xml-tag">$1</span>')
    .replace(
      /([\w:]+)=&quot;([^&]*)&quot;/g,
      '<span class="xml-attr">$1</span>=<span class="xml-val">&quot;$2&quot;</span>',
    );
}

// FILTERS
function getCheckedLevels() {
  return [...document.querySelectorAll(".lvl-check:checked")].map(
    (c) => c.value,
  );
}

function syncLevelState() {
  state.levelFilter = getCheckedLevels();
  state.noLevels = state.levelFilter.length === 0;
}

// Level checkboxes apply immediately; Apply Filters stays for the other controls.
function onLevelCheckboxChange() {
  stripQueryKeys(["level"]);
  const parsed = parseQuery(
    document.getElementById("search-input").value,
  );
  state.query = parsed;
  state.search = parsed.freeText;
  syncLevelState();
  renderQueryChips(parsed.chips);
  hideSuggestions();
  state.page = 1;
  loadEvents();
}

document.querySelectorAll(".lvl-check").forEach((cb) => {
  cb.addEventListener("change", onLevelCheckboxChange);
});

// QUERY SYNTAX
const LEVEL_ALIASES = {
  crit: "Critical",
  critical: "Critical",
  err: "Error",
  error: "Error",
  warn: "Warning",
  warning: "Warning",
  info: "Information",
  information: "Information",
  verb: "Verbose",
  verbose: "Verbose",
};

const QUERY_HELP = [
  ["level", "critical · error · warning · information · verbose"],
  ["event_id", "e.g. 4624, 4625"],
  ["source", "provider name"],
  ["computer", "hostname"],
  ["channel", "e.g. Security"],
  ["user", "TargetUserName / SubjectUserName"],
  ["ip", "IpAddress"],
  ["notable", "1 / 0"],
];

const QUERY_KEYS = new Set(QUERY_HELP.map(([k]) => k).concat(["eid"]));

function tokenizeQuery(text) {
  const tokens = [];
  const free = [];
  const re = /(\w+):(?:"([^"]*)"|(\S+))|"([^"]*)"|(\S+)/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    if (m[1]) {
      const key = m[1].toLowerCase();
      const value = m[2] !== undefined ? m[2] : m[3];
      if (QUERY_KEYS.has(key)) tokens.push({ key, value, raw: m[0] });
      else free.push(m[0]);
    } else if (m[4] !== undefined) {
      free.push(m[4]);
    } else {
      free.push(m[5]);
    }
  }
  return { tokens, free };
}

function parseQuery(text) {
  const { tokens, free } = tokenizeQuery(text);
  const filters = {
    levels: [],
    event_ids: [],
    sources: [],
    computers: [],
    channels: [],
    users: [],
    ips: [],
  };
  let notable = null;

  tokens.forEach((t) => {
    const key = t.key === "eid" ? "event_id" : t.key;
    if (key === "level") {
      t.value.split(",").forEach((v) => {
        const lv = LEVEL_ALIASES[v.trim().toLowerCase()];
        if (lv && !filters.levels.includes(lv)) filters.levels.push(lv);
      });
    } else if (key === "event_id") {
      t.value.split(",").forEach((v) => {
        v = v.trim();
        if (/^\d+$/.test(v) && !filters.event_ids.includes(v))
          filters.event_ids.push(v);
      });
    } else if (key === "notable") {
      notable = !/^(0|false|no)$/i.test(t.value);
    } else if (key === "source") filters.sources.push(t.value);
    else if (key === "computer") filters.computers.push(t.value);
    else if (key === "channel") filters.channels.push(t.value);
    else if (key === "user") filters.users.push(t.value);
    else if (key === "ip") filters.ips.push(t.value);
  });

  return { filters, freeText: free.join(" "), notable, chips: tokens };
}

function syncSidebarFromQuery(f) {
  if (f.levels.length) {
    document.querySelectorAll(".lvl-check").forEach((c) => {
      c.checked = f.levels.includes(c.value);
    });
  }
  if (f.event_ids.length)
    document.getElementById("eid-filter").value = f.event_ids[0];
  if (f.sources.length)
    document.getElementById("src-filter").value = f.sources[0];
}

function stripQueryKeys(keys) {
  const input = document.getElementById("search-input");
  input.value = input.value
    .replace(/(\w+):(?:"[^"]*"|\S+)/g, (m, k) =>
      keys.includes(k.toLowerCase()) ? "" : m,
    )
    .replace(/\s+/g, " ")
    .trim();
}

function renderQueryChips(chips) {
  const wrap = document.getElementById("query-chips");
  wrap.innerHTML = "";
  if (!chips || !chips.length) {
    wrap.style.display = "none";
    return;
  }
  wrap.style.display = "flex";
  chips.forEach((t) => {
    const chip = document.createElement("span");
    chip.className = "qchip";
    const label = document.createElement("span");
    label.textContent = `${t.key}:${t.value}`;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = "×";
    btn.setAttribute("aria-label", `Remove filter ${t.key}:${t.value}`);
    btn.onclick = () => removeQueryToken(t.raw);
    chip.appendChild(label);
    chip.appendChild(btn);
    wrap.appendChild(chip);
  });
}

function removeQueryToken(raw) {
  const input = document.getElementById("search-input");
  const idx = input.value.indexOf(raw);
  if (idx >= 0) {
    input.value = (
      input.value.slice(0, idx) + input.value.slice(idx + raw.length)
    )
      .replace(/\s+/g, " ")
      .trim();
  }
  applyQuery();
}

function applyQuery() {
  const parsed = parseQuery(
    document.getElementById("search-input").value,
  );
  state.query = parsed;
  state.search = parsed.freeText;

  syncSidebarFromQuery(parsed.filters);
  if (parsed.notable !== null) {
    document.getElementById("notable-filter").checked = parsed.notable;
  }

  // Keep the sidebar-derived fallback in sync with what is visible
  syncLevelState();
  state.eidFilter = document.getElementById("eid-filter").value.trim();
  state.srcFilter = document.getElementById("src-filter").value.trim();
  state.notableOnly = document.getElementById("notable-filter").checked;
  updateFilterClearButtons();

  renderQueryChips(parsed.chips);
  state.page = 1;
  loadEvents();
}

// The sidebar filters apply on Enter; the Apply button stays as a fallback.
function onFilterKeydown(e) {
  if (e.key !== "Enter") return;
  e.preventDefault();
  applyFilters();
}

function clearFilter(id) {
  const input = document.getElementById(id);
  if (!input) return;
  input.value = "";
  updateFilterClearButtons();
  applyFilters();
  input.focus();
}

function updateFilterClearButtons() {
  ["eid-filter", "src-filter"].forEach((id) => {
    const input = document.getElementById(id);
    const button = document.getElementById(id + "-clear");
    if (input && button) button.hidden = !input.value.trim();
  });
}

function applyFilters() {
  // Explicit sidebar action wins: drop its tokens, keep the visible controls
  stripQueryKeys(["level", "event_id", "eid", "source"]);

  const parsed = parseQuery(
    document.getElementById("search-input").value,
  );
  state.query = parsed;
  state.search = parsed.freeText;
  renderQueryChips(parsed.chips);

  syncLevelState();
  state.eidFilter = document.getElementById("eid-filter").value.trim();
  state.srcFilter = document.getElementById("src-filter").value.trim();
  state.notableOnly = document.getElementById("notable-filter").checked;
  updateFilterClearButtons();
  hideSuggestions();
  state.page = 1;
  loadEvents();
}

function debounceSearch() {
  clearTimeout(searchTimeout);
  searchTimeout = setTimeout(applyQuery, 350);
}

// AUTOCOMPLETE
let suggestItems = [];
let suggestIndex = -1;
let suggestRange = null;

function onSearchInput() {
  showSuggestions();
  debounceSearch();
}

function currentFragment() {
  const input = document.getElementById("search-input");
  const pos = input.selectionStart ?? input.value.length;
  const before = input.value.slice(0, pos);
  const m = before.match(/(\S*)$/);
  const frag = m ? m[1] : "";
  return { frag, start: pos - frag.length, end: pos };
}

function showSuggestions() {
  const box = document.getElementById("query-suggest");
  const { frag, start, end } = currentFragment();
  suggestRange = { start, end };

  if (!frag) {
    hideSuggestions();
    return;
  }

  let items = [];
  const kv = frag.match(/^(\w+):(.*)$/);

  if (kv) {
    const key = kv[1].toLowerCase();
    const q = kv[2].toLowerCase();
    if (key === "level") {
      const seen = new Set();
      items = Object.entries(LEVEL_ALIASES)
        .filter(([alias]) => alias.startsWith(q))
        .filter(([, lv]) => {
          if (seen.has(lv)) return false;
          seen.add(lv);
          return true;
        })
        .map(([alias, lv]) => ({
          label: `level:${alias}`,
          hint: lv,
          insert: `level:${alias}`,
        }));
    } else if (key === "source" && state.summaryData) {
      items = state.summaryData.top_sources
        .map(([s]) => s)
        .filter((s) => s.toLowerCase().includes(q))
        .slice(0, 8)
        .map((s) => ({
          label: `source:"${s}"`,
          insert: `source:"${s}"`,
        }));
    } else if (key === "event_id" && state.summaryData) {
      items = (state.summaryData.top_event_ids || [])
        .filter(
          (x) =>
            String(x.id).startsWith(q) ||
            (x.label || "").toLowerCase().includes(q),
        )
        .slice(0, 8)
        .map((x) => ({
          label: `event_id:${x.id}`,
          hint: x.label,
          insert: `event_id:${x.id}`,
        }));
    }
  } else {
    items = QUERY_HELP.filter(([k]) =>
      k.startsWith(frag.toLowerCase()),
    ).map(([k, hint]) => ({ label: `${k}:`, hint, insert: `${k}:` }));
  }

  if (!items.length) {
    hideSuggestions();
    return;
  }

  suggestItems = items;
  suggestIndex = -1;
  box.innerHTML = "";
  items.forEach((it) => {
    const el = document.createElement("div");
    el.className = "qs-item";
    const lab = document.createElement("span");
    lab.className = "qs-label";
    lab.textContent = it.label;
    el.appendChild(lab);
    if (it.hint) {
      const h = document.createElement("span");
      h.className = "qs-hint";
      h.textContent = it.hint;
      el.appendChild(h);
    }
    el.addEventListener("mousedown", (ev) => {
      ev.preventDefault();
      applySuggestion(it);
    });
    box.appendChild(el);
  });
  box.style.display = "block";
}

function hideSuggestions() {
  const box = document.getElementById("query-suggest");
  if (box) box.style.display = "none";
  suggestItems = [];
  suggestIndex = -1;
}

function hideSuggestionsSoon() {
  setTimeout(hideSuggestions, 120);
}

function applySuggestion(it) {
  const input = document.getElementById("search-input");
  if (!suggestRange) return;
  const v = input.value;
  input.value =
    v.slice(0, suggestRange.start) +
    it.insert +
    " " +
    v.slice(suggestRange.end);
  const pos = suggestRange.start + it.insert.length + 1;
  input.focus();
  input.setSelectionRange(pos, pos);
  hideSuggestions();
  applyQuery();
}

function onSearchKeydown(e) {
  const box = document.getElementById("query-suggest");
  if (!box || box.style.display === "none" || !suggestItems.length)
    return;
  if (e.key === "ArrowDown") {
    e.preventDefault();
    suggestIndex = (suggestIndex + 1) % suggestItems.length;
    highlightSuggestion();
  } else if (e.key === "ArrowUp") {
    e.preventDefault();
    suggestIndex =
      (suggestIndex - 1 + suggestItems.length) % suggestItems.length;
    highlightSuggestion();
  } else if (e.key === "Enter" && suggestIndex >= 0) {
    e.preventDefault();
    applySuggestion(suggestItems[suggestIndex]);
  } else if (e.key === "Escape") {
    hideSuggestions();
  }
}

function highlightSuggestion() {
  [...document.querySelectorAll(".qs-item")].forEach((el, i) => {
    el.classList.toggle("active", i === suggestIndex);
  });
}

// SORT (server-side across the whole filtered result set)
// Only Level and Date/Time are sortable. The default order is record order
// (oldest first), so the first Date/Time click goes newest-first to be visible.
const SORT_COLS = ["level", "time"];
const SORT_FIRST_DIR = { level: 1, time: -1 };
let sortCol = "",
  sortDir = 1;

function sortBy(col) {
  if (!SORT_COLS.includes(col)) return;
  if (sortCol === col) sortDir *= -1;
  else {
    sortCol = col;
    sortDir = SORT_FIRST_DIR[col] || 1;
  }
  state.page = 1;
  updateSortIndicators();
  loadEvents();
}

function updateSortIndicators() {
  document.querySelectorAll("thead th[data-col]").forEach((th) => {
    const active = th.dataset.col === sortCol;
    th.classList.toggle("sorted", active);
    const arrow = th.querySelector(".sort-arrow");
    if (arrow)
      arrow.textContent = active ? (sortDir === 1 ? "↑" : "↓") : "↕";
    if (active) {
      th.setAttribute(
        "aria-sort",
        sortDir === 1 ? "ascending" : "descending",
      );
    } else {
      th.removeAttribute("aria-sort");
    }
  });
}

// DETAIL PANEL RESIZE
const splitter = document.getElementById("detail-splitter");
const detailPanel = document.getElementById("detail-panel");
let isDragging = false;

function detailMaxHeight() {
  return Math.min(window.innerHeight * 0.72, window.innerHeight - 200);
}

function setDetailHeight(h) {
  h = Math.max(160, Math.min(h, detailMaxHeight()));
  detailPanel.classList.remove("collapsed");
  document.documentElement.style.setProperty("--detail-h", h + "px");
  localStorage.setItem("evtxDetailH", String(Math.round(h)));
  return h;
}

(function restoreDetailHeight() {
  const saved = parseInt(localStorage.getItem("evtxDetailH") || "", 10);
  if (!isNaN(saved)) {
    const h = Math.max(160, Math.min(saved, detailMaxHeight()));
    document.documentElement.style.setProperty("--detail-h", h + "px");
  }
})();

splitter.addEventListener("pointerdown", (e) => {
  isDragging = true;
  splitter.classList.add("dragging");
  splitter.setPointerCapture(e.pointerId);
  document.body.style.userSelect = "none";
  document.body.style.cursor = "row-resize";
});

splitter.addEventListener("pointermove", (e) => {
  if (!isDragging) return;
  setDetailHeight(window.innerHeight - e.clientY);
});

function endDrag() {
  if (!isDragging) return;
  isDragging = false;
  splitter.classList.remove("dragging");
  document.body.style.userSelect = "";
  document.body.style.cursor = "";
}
splitter.addEventListener("pointerup", endDrag);
splitter.addEventListener("pointercancel", endDrag);

splitter.addEventListener("dblclick", () => {
  if (detailPanel.classList.contains("collapsed")) {
    const saved = parseInt(
      localStorage.getItem("evtxDetailH") || "300",
      10,
    );
    detailPanel.classList.remove("collapsed");
    document.documentElement.style.setProperty(
      "--detail-h",
      saved + "px",
    );
  } else {
    detailPanel.classList.add("collapsed");
  }
});

splitter.addEventListener("keydown", (e) => {
  if (e.key === "ArrowUp" || e.key === "ArrowDown") {
    e.preventDefault();
    const cur = detailPanel.classList.contains("collapsed")
      ? 160
      : detailPanel.getBoundingClientRect().height;
    setDetailHeight(cur + (e.key === "ArrowUp" ? 24 : -24));
  }
});

// PAGINATION
function updatePagination() {
  document.getElementById("pg-info").textContent =
    `Page ${state.page} / ${state.totalPages}`;
  const jump = document.getElementById("pg-jump");
  jump.max = state.totalPages;
  jump.disabled = state.totalPages <= 1;
  document.getElementById("pg-first").disabled = state.page <= 1;
  document.getElementById("pg-prev").disabled = state.page <= 1;
  document.getElementById("pg-next").disabled =
    state.page >= state.totalPages;
  document.getElementById("pg-last").disabled =
    state.page >= state.totalPages;
}

function goPage(p) {
  if (!Number.isFinite(p)) return;
  p = Math.max(1, Math.min(p, state.totalPages));
  if (p === state.page) return;
  state.page = p;
  loadEvents();
}

// G opens a small overlay so the analyst can type an exact page number.
function openGotoPage() {
  if (!state.caseId || state.view !== "events") return;
  const overlay = document.getElementById("goto-overlay");
  const input = document.getElementById("goto-input");
  document.getElementById("goto-max").textContent = state.totalPages;
  input.min = 1;
  input.max = state.totalPages;
  input.value = state.page;
  overlay.classList.add("open");
  input.focus();
  input.select();
}

function closeGotoPage() {
  document.getElementById("goto-overlay").classList.remove("open");
}

function submitGotoPage() {
  const value = parseInt(document.getElementById("goto-input").value, 10);
  closeGotoPage();
  goPage(value);
}

document.getElementById("goto-overlay").addEventListener("click", (e) => {
  if (e.target.id === "goto-overlay") closeGotoPage();
});

// EXPORT (one button; the overlay picks format, CSV separator and scope)
let exportFormat = "csv";

function openExportPanel() {
  if (!state.caseId) return;
  selectExportFormat("csv");
  const scope = state.viewAll
    ? "All evidence"
    : labelOf(state.sessionId) || "No evidence selected";
  const filtered = state.totalFiltered
    ? ` · ${state.totalFiltered.toLocaleString()} ${
        Object.keys(exportFilters()).length ? "filtered " : ""
      }event(s)`
    : "";
  document.getElementById("export-scope").textContent = scope + filtered;
  document.getElementById("export-status").textContent = "";
  document.getElementById("export-overlay").classList.add("open");
}

function closeExportPanel() {
  document.getElementById("export-overlay").classList.remove("open");
}

function selectExportFormat(format) {
  exportFormat = format;
  document.querySelectorAll(".export-format").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.exportFormat === format);
  });
  const isCsv = format === "csv";
  const isManifest = format === "case_json";
  document.getElementById("export-csv-options").style.display = isCsv
    ? ""
    : "none";
  document.getElementById("export-xml-row").style.display = isManifest
    ? "none"
    : "";
  document.getElementById("export-status").textContent = "";
}

function exportFilters() {
  const params = buildEventParams();
  const filters = {};
  [
    "search",
    "level",
    "event_id",
    "source",
    "notable",
    "computer",
    "channel",
    "user",
    "ip",
    "from",
    "to",
  ].forEach((key) => {
    const value = params.get(key);
    if (value === null || value === "") return;
    if (key === "notable" && value === "0") return;
    filters[key] = value;
  });
  return filters;
}

async function runExport() {
  if (!state.caseId) return;
  const status = document.getElementById("export-status");
  const button = document.getElementById("export-run");
  button.disabled = true;
  status.textContent = "Writing export…";
  const payload = {
    format: exportFormat,
    include_xml: document.getElementById("export-include-xml").checked,
    csv_delimiter: document.getElementById("export-delimiter").value,
    filters: exportFilters(),
    session_ids:
      state.viewAll || !state.sessionId ? [] : [state.sessionId],
  };
  const { ok, body } = await api(`/api/cases/${state.caseId}/export`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
  button.disabled = false;
  if (!ok) {
    status.textContent = body.error || "Export failed";
    return;
  }
  const events = body.events == null ? "" : ` · ${body.events} events`;
  const bytes = body.bytes == null ? "" : ` · ${body.bytes.toLocaleString()} bytes`;
  status.textContent = `${body.path}${events}${bytes}`;
}

// VISUALIZE (bars or gradient line) visibility
const TL_VIS_KEY = "evtxVolumeVisible";
const TL_MODE_KEY = "evtxVolumeMode";
let volumeVisible = true;
let timelineMode = "bars";

function loadVolumePref() {
  try {
    const saved = localStorage.getItem(TL_VIS_KEY);
    if (saved !== null) volumeVisible = saved === "1";
    const mode = localStorage.getItem(TL_MODE_KEY);
    if (mode === "bars" || mode === "line") timelineMode = mode;
  } catch (e) {
    /* ignore malformed prefs */
  }
  const cb = document.getElementById("tl-toggle");
  if (cb) cb.checked = volumeVisible;
  document.querySelectorAll('input[name="tl-mode"]').forEach((radio) => {
    radio.checked = radio.value === timelineMode;
  });
  applyTimelineMode();
}

function applyVolumeVisibility() {
  const panel = document.getElementById("timeline-panel");
  const hasData = !!(
    state.timeline &&
    state.timeline.buckets &&
    state.timeline.buckets.length
  );
  panel.style.display = volumeVisible && hasData ? "" : "none";

  const btn = document.getElementById("tl-btn");
  if (btn) btn.classList.toggle("muted", !volumeVisible);

  syncRangeBar();
  renderTimelineLine();
}

// ---- Line mode: a smoothed volume profile with a gradient area fill ----
function setTimelineMode(mode) {
  timelineMode = mode === "line" ? "line" : "bars";
  try {
    localStorage.setItem(TL_MODE_KEY, timelineMode);
  } catch (e) {
    /* ignore */
  }
  applyTimelineMode();
  renderTimelineLine();
  const menu = document.getElementById("tl-menu");
  if (menu) menu.style.display = "none";
  document
    .getElementById("tl-btn")
    .setAttribute("aria-expanded", "false");
}

function applyTimelineMode() {
  const timeline = document.getElementById("timeline");
  if (timeline) {
    timeline.classList.toggle("mode-line", timelineMode === "line");
  }
  document.querySelectorAll('input[name="tl-mode"]').forEach((radio) => {
    radio.checked = radio.value === timelineMode;
  });
}

function renderTimelineLine() {
  const area = document.getElementById("tl-line-area");
  const stroke = document.getElementById("tl-line-stroke");
  if (!area || !stroke) return;
  const tl = state.timeline;
  if (!tl || !tl.buckets || !tl.buckets.length) {
    area.setAttribute("d", "");
    stroke.setAttribute("d", "");
    return;
  }
  const W = 1000;
  const H = 100;
  const pad = 6;
  const buckets = tl.buckets;
  const max = Math.max(...buckets.map((b) => b.total), 1);
  let points = buckets.map((b, i) => {
    const x = buckets.length === 1 ? W / 2 : (i / (buckets.length - 1)) * W;
    const y = H - pad - (b.total / max) * (H - pad * 2);
    return [x, y];
  });
  // A single bucket has no horizontal span; duplicate it so the area still
  // fills the strip instead of collapsing to a vertical line.
  if (points.length === 1) {
    points = [
      [0, points[0][1]],
      [W, points[0][1]],
    ];
  }
  let line = "";
  points.forEach(([x, y], i) => {
    line += `${i === 0 ? "M" : "L"}${x.toFixed(2)} ${y.toFixed(2)} `;
  });
  const firstX = points[0][0].toFixed(2);
  const lastX = points[points.length - 1][0].toFixed(2);
  const areaPath = `M${firstX} ${H} ${line}L${lastX} ${H} Z`;
  area.setAttribute("d", areaPath);
  stroke.setAttribute("d", line.trim());
}

// When the graph is hidden an active time range has nowhere to show its
// "Reset range" control, so surface a compact strip instead.
function syncRangeBar() {
  const bar = document.getElementById("range-bar");
  const label = document.getElementById("range-bar-label");
  if (!bar) return;
  const active =
    !volumeVisible && state.timeFrom != null && state.timeTo != null;
  if (!active) {
    bar.style.display = "none";
    return;
  }
  label.textContent = `${fmtTs(state.timeFrom)} → ${fmtTs(state.timeTo)}`;
  bar.style.display = "flex";
}

function toggleVolumeMenu(e) {
  e.stopPropagation();
  const menu = document.getElementById("tl-menu");
  const open = menu.style.display !== "block";
  menu.style.display = open ? "block" : "none";
  document
    .getElementById("tl-btn")
    .setAttribute("aria-expanded", open ? "true" : "false");
}

document.getElementById("tl-toggle").addEventListener("change", (ev) => {
  volumeVisible = ev.target.checked;
  try {
    localStorage.setItem(TL_VIS_KEY, volumeVisible ? "1" : "0");
  } catch (e) {
    /* ignore */
  }
  applyVolumeVisibility();
  const menu = document.getElementById("tl-menu");
  if (menu) menu.style.display = "none";
  document
    .getElementById("tl-btn")
    .setAttribute("aria-expanded", "false");
});

// COLUMNS
const COL_PREFS_KEY = "evtxColumns";
let visibleColumns = { computer: true, channel: true };

function loadColumnPrefs() {
  try {
    const saved = JSON.parse(localStorage.getItem(COL_PREFS_KEY) || "{}");
    Object.keys(visibleColumns).forEach((k) => {
      if (typeof saved[k] === "boolean") visibleColumns[k] = saved[k];
    });
  } catch (e) {
    /* ignore malformed prefs */
  }
}

function applyColumnVisibility() {
  const table = document.getElementById("event-table");
  Object.entries(visibleColumns).forEach(([col, visible]) => {
    table.classList.toggle("hide-" + col, !visible);
  });
  document
    .querySelectorAll("#col-menu input[data-col-toggle]")
    .forEach((cb) => {
      cb.checked = !!visibleColumns[cb.dataset.colToggle];
    });
}

function toggleColumnMenu(e) {
  e.stopPropagation();
  const menu = document.getElementById("col-menu");
  const open = menu.style.display !== "block";
  menu.style.display = open ? "block" : "none";
  document
    .getElementById("col-btn")
    .setAttribute("aria-expanded", open ? "true" : "false");
}

document
  .querySelectorAll("#col-menu input[data-col-toggle]")
  .forEach((cb) => {
    cb.addEventListener("change", () => {
      visibleColumns[cb.dataset.colToggle] = cb.checked;
      localStorage.setItem(COL_PREFS_KEY, JSON.stringify(visibleColumns));
      applyColumnVisibility();
    });
  });

document.addEventListener("click", (e) => {
  if (!e.target.closest("#col-menu-wrap")) {
    const menu = document.getElementById("col-menu");
    if (menu) {
      menu.style.display = "none";
      document
        .getElementById("col-btn")
        .setAttribute("aria-expanded", "false");
    }
  }
  if (!e.target.closest("#tl-menu-wrap")) {
    const menu = document.getElementById("tl-menu");
    if (menu) {
      menu.style.display = "none";
      document
        .getElementById("tl-btn")
        .setAttribute("aria-expanded", "false");
    }
  }
});

// ---- MCP server control ----
let mcpState = {
  enabled: false,
  url: "",
  token_masked: "",
  tool_count: 9,
  blocked_reason: null,
};
let mcpToken = ""; // full token, memory only: set by enable/rotate
let mcpRevealed = false;
let mcpTab = "opencode";

async function loadMcpStatus() {
  try {
    const r = await fetch("/api/mcp/status", { cache: "no-store" });
    if (r.ok) mcpState = await r.json();
  } catch (e) {
    /* server unreachable; keep the last known state */
  }
  renderMcpState();
}

// Returns { text, path, cli? } for the selected client. Shapes follow each
// client's current docs (OpenCode v2 uses mcp.servers, not mcp.<name>).
function mcpSnippet() {
  const url =
    mcpState.url || `http://127.0.0.1:${location.port || 5001}/mcp`;
  const token = mcpToken || "<token>";
  const auth = `Bearer ${token}`;
  if (mcpTab === "claudecode") {
    return {
      path: "~/.mcp.json (project) or ~/.claude.json (user)",
      text: JSON.stringify(
        {
          mcpServers: {
            "evtx-workbench": {
              type: "http",
              url,
              headers: { Authorization: auth },
            },
          },
        },
        null,
        2,
      ),
      cli: `claude mcp add --transport http evtx-workbench ${url} --header "Authorization: ${auth}"`,
    };
  }
  if (mcpTab === "claude") {
    return {
      path: "claude_desktop_config.json — bridge via npx mcp-remote (works on every build)",
      text: JSON.stringify(
        {
          mcpServers: {
            "evtx-workbench": {
              command: "npx",
              args: ["-y", "mcp-remote", url, "--header", `Authorization: ${auth}`],
            },
          },
        },
        null,
        2,
      ),
    };
  }
  if (mcpTab === "openclaw") {
    return {
      path: "~/.openclaw/openclaw.json",
      text: JSON.stringify(
        {
          mcp: {
            servers: {
              "evtx-workbench": {
                transport: "streamable-http",
                url,
                headers: { Authorization: auth },
              },
            },
          },
        },
        null,
        2,
      ),
      cli: `openclaw mcp add evtx-workbench --url ${url.replace(/^https?:\/\//, "")} --transport streamable-http`,
    };
  }
  if (mcpTab === "codex") {
    return {
      path: "~/.codex/config.toml (or project .codex/config.toml)",
      text:
        `[mcp_servers.evtx-workbench]\n` +
        `url = "${url}"\n` +
        `http_headers = { Authorization = "${auth}" }\n`,
    };
  }
  return {
    path: "opencode.json (project) or ~/.config/opencode/opencode.json",
    text: JSON.stringify(
      {
        mcp: {
          servers: {
            "evtx-workbench": {
              type: "remote",
              url,
              headers: { Authorization: auth },
            },
          },
        },
      },
      null,
      2,
    ),
    cli: `opencode mcp add evtx-workbench --url ${url} --header "Authorization=${auth}"`,
  };
}

function renderMcpState() {
  const btn = document.getElementById("mcp-btn");
  if (!btn) return;
  const on = !!mcpState.enabled;
  const blocked = mcpState.blocked_reason;
  btn.classList.toggle("on", on);
  btn.classList.toggle("blocked", !!blocked);
  btn.setAttribute("aria-pressed", on ? "true" : "false");
  document.getElementById("mcp-state").textContent = on
    ? "MCP on"
    : "MCP off";
  btn.title = blocked
    ? "MCP is unavailable on a non-loopback bind address (EVTXWB_MCP_ALLOW_REMOTE=1 overrides)"
    : on
      ? "MCP server is on — click to turn it off"
      : "MCP server is off — click to turn it on";

  const status = document.getElementById("mcp-panel-status");
  if (status) {
    status.textContent = blocked
      ? `blocked (${blocked})`
      : on
        ? "on — agents can connect"
        : "off";
  }
  const switchEl = document.getElementById("mcp-switch");
  if (switchEl) switchEl.checked = on;
  const endpoint = document.getElementById("mcp-endpoint");
  if (endpoint) endpoint.textContent = mcpState.url || "—";
  const tokenEl = document.getElementById("mcp-token");
  if (tokenEl) {
    tokenEl.textContent =
      (mcpRevealed && mcpToken) || mcpState.token_masked || "—";
  }
  const revealBtn = document.getElementById("mcp-reveal-btn");
  if (revealBtn) revealBtn.textContent = mcpRevealed ? "Hide" : "Reveal";
  const snippet = mcpSnippet();
  const snippetEl = document.getElementById("mcp-snippet");
  if (snippetEl) snippetEl.textContent = snippet.text;
  const hintEl = document.getElementById("mcp-snippet-hint");
  if (hintEl) {
    hintEl.textContent =
      "File: " + snippet.path + (snippet.cli ? " · or: " + snippet.cli : "");
  }
}

async function toggleMcp() {
  if (mcpState.blocked_reason) {
    openMcpPanel();
    return;
  }
  const enable = !mcpState.enabled;
  try {
    const r = await fetch(enable ? "/api/mcp/enable" : "/api/mcp/disable", {
      method: "POST",
    });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) {
      alert(body.error || "MCP request failed");
      return;
    }
    mcpToken = enable ? body.token || "" : "";
    mcpRevealed = false;
    await loadMcpStatus();
    if (enable) openMcpPanel();
  } catch (e) {
    alert("Cannot reach the server");
  }
}

function onMcpSwitch(checked) {
  if (checked !== !!mcpState.enabled) toggleMcp();
}

async function rotateMcpToken() {
  try {
    const r = await fetch("/api/mcp/rotate", { method: "POST" });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) {
      alert(body.error || "Token rotation failed");
      return;
    }
    mcpToken = body.token || "";
    mcpRevealed = false;
    await loadMcpStatus();
  } catch (e) {
    alert("Cannot reach the server");
  }
}

async function revealMcpToken() {
  if (mcpToken && mcpRevealed) {
    mcpRevealed = false;
    renderMcpState();
    return;
  }
  try {
    const r = await fetch("/api/mcp/reveal", { method: "POST" });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) {
      alert(body.error || "Reveal failed");
      return;
    }
    mcpToken = body.token || "";
    mcpRevealed = !!mcpToken;
    renderMcpState();
  } catch (e) {
    alert("Cannot reach the server");
  }
}

async function copyMcpToken() {
  if (!mcpToken) await revealMcpToken();
  const value = mcpToken;
  const out = document.getElementById("mcp-copy-out");
  if (!value) {
    if (out) out.textContent = "Nothing to copy — enable MCP first";
    return;
  }
  try {
    await navigator.clipboard.writeText(value);
    if (out) out.textContent = "Token copied";
  } catch (e) {
    if (out) out.textContent = "Copy failed — reveal and select it";
  }
}

async function copyMcpSnippet() {
  const out = document.getElementById("mcp-copy-out");
  try {
    await navigator.clipboard.writeText(mcpSnippet().text);
    if (out) out.textContent = "Config copied";
  } catch (e) {
    if (out) out.textContent = "Copy failed — select it manually";
  }
}

async function testMcp() {
  const out = document.getElementById("mcp-test-out");
  if (!out) return;
  if (!mcpToken) await revealMcpToken();
  if (!mcpToken) {
    out.textContent = "Enable MCP first, then test";
    return;
  }
  out.textContent = "Testing…";
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 6000);
  try {
    const r = await fetch("/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${mcpToken}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-11-25",
          capabilities: {},
          clientInfo: { name: "evtx-workbench-ui", version: "1" },
        },
      }),
      signal: ctl.signal,
    });
    out.textContent = r.ok
      ? `OK — HTTP ${r.status}`
      : `Failed — HTTP ${r.status}`;
  } catch (e) {
    out.textContent =
      "Failed — " + (e.name === "AbortError" ? "timeout" : "network error");
  } finally {
    clearTimeout(timer);
    ctl.abort();
  }
}

function openMcpPanel() {
  document.getElementById("mcp-overlay").classList.add("open");
  renderMcpState();
  loadMcpStatus();
}

function closeMcpPanel() {
  document.getElementById("mcp-overlay").classList.remove("open");
}

function selectMcpTab(tab) {
  mcpTab = tab;
  document.querySelectorAll("[data-mcp-tab]").forEach((b) => {
    b.classList.toggle("active", b.dataset.mcpTab === tab);
  });
  renderMcpState();
}

document.getElementById("mcp-overlay").addEventListener("click", (e) => {
  if (e.target.id === "mcp-overlay") closeMcpPanel();
});

document.addEventListener("keydown", (e) => {
  if (
    e.key === "Escape" &&
    document.getElementById("mcp-overlay").classList.contains("open")
  ) {
    closeMcpPanel();
  }
});

// ===========================================================================
// NOTEBOOK: star / note / tag, saved searches
// ===========================================================================

function noteStatus(text) {
  const el = document.getElementById("note-status");
  if (!el) return;
  el.textContent = text || "";
  if (text) setTimeout(() => { if (el.textContent === text) el.textContent = ""; }, 2200);
}

// Notes and stars write themselves. The note is debounced while typing and
// flushed on blur, so there is no Save button and no way to lose a draft when
// the selection moves.
let noteDraft = null;
let noteSaveTimer = null;

function noteSelection() {
  const ev = state.selectedFull || state.selectedEvent;
  const sid = state.selectedSessionId || state.sessionId;
  if (!ev || !sid) return null;
  return { ev, sid, rid: String(ev.record_id) };
}

function onNoteInput() {
  const sel = noteSelection();
  if (!sel) return;
  noteDraft = {
    sid: sel.sid,
    rid: sel.rid,
    note: document.getElementById("note-input").value || "",
  };
  clearTimeout(noteSaveTimer);
  noteSaveTimer = setTimeout(() => {
    saveAnnotation();
  }, 700);
}

function onNoteBlur() {
  clearTimeout(noteSaveTimer);
  if (!noteDraft) return;
  saveAnnotation();
}

function renderNoteStrip() {
  const ev = state.selectedFull || state.selectedEvent;
  const strip = document.getElementById("note-strip");
  if (!ev || !state.caseId) {
    strip.style.display = "none";
    return;
  }
  strip.style.display = "flex";
  const a = annotationFor(ev) || { starred: false, note: "" };
  const star = document.getElementById("star-btn");
  star.textContent = a.starred ? "★" : "☆";
  star.classList.toggle("on", !!a.starred);
  star.setAttribute("aria-pressed", a.starred ? "true" : "false");
  const noteInput = document.getElementById("note-input");
  // Never overwrite the field while it has focus: an autosave reply can land
  // halfway through the next word otherwise.
  if (document.activeElement !== noteInput) noteInput.value = a.note || "";
  noteDraft = null;
}

// One write path for stars and notes. Tags are kept as they are on the server
// so a note saved here never silently erases them.
async function writeAnnotation(sid, recordId, fields, silent) {
  if (!state.caseId) return false;
  const stored = state.annotations[sid + ":" + String(recordId)] || {};
  const payload = {
    session_id: sid,
    record_id: Number(recordId),
    starred: fields.starred !== undefined ? !!fields.starred : !!stored.starred,
    tags: stored.tags || [],
    note: (fields.note || "").slice(0, 2000),
  };
  const res = await api(`/api/cases/${state.caseId}/annotations`, {
    method: "PUT",
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    if (!silent) noteStatus(res.body.error || "Save failed");
    return false;
  }
  state.annotations = indexAnnotations(res.body.annotations);
  renderNotebook();
  return true;
}

async function saveAnnotation(overrides = {}) {
  const sel = noteSelection();
  if (!sel || !state.caseId) return;
  const stored = annotationFor(sel.ev) || { starred: false, note: "" };
  const ok = await writeAnnotation(
    sel.sid,
    sel.rid,
    {
      starred:
        overrides.starred !== undefined ? overrides.starred : !!stored.starred,
      note: document.getElementById("note-input").value || "",
    },
    false,
  );
  if (!ok) return;
  noteDraft = null;
  renderNoteStrip();
  renderTable(state.allEvents);
  noteStatus("Saved");
}

// Called before the selection changes: writes a pending note for the record
// that is about to lose focus.
async function flushNoteDraft() {
  const draft = noteDraft;
  noteDraft = null;
  if (!draft || !state.caseId) return;
  const stored = state.annotations[draft.sid + ":" + draft.rid] || {};
  if ((stored.note || "") === draft.note) return;
  const ok = await writeAnnotation(
    draft.sid,
    draft.rid,
    { starred: !!stored.starred, note: draft.note },
    true,
  );
  if (!ok) noteStatus("Note not saved");
}

async function toggleStar() {
  const ev = state.selectedFull || state.selectedEvent;
  if (!ev) return;
  const current = annotationFor(ev);
  await saveAnnotation({ starred: !(current && current.starred) });
}

// Resolves one annotation to the event it points at, so the notebook can show
// what was starred (event id, time, message) without depending on the current
// search, page or evidence tab.
async function starredEvent(sid, rid) {
  const key = sid + ":" + String(rid);
  if (Object.prototype.hasOwnProperty.call(state.starredCache, key)) {
    return state.starredCache[key];
  }
  try {
    const response = await fetch(
      `/event_detail/${sid}/${encodeURIComponent(String(rid))}`,
      { cache: "no-store" },
    );
    if (!response.ok) throw new Error("not found");
    const event = await response.json();
    state.starredCache[key] = event;
    return event;
  } catch (e) {
    state.starredCache[key] = null;
    return null;
  }
}

let notebookSeq = 0;

async function renderNotebook() {
  const list = document.getElementById("starred-list");
  const note = document.getElementById("rail-starred");
  if (!list || !note) return;
  const starred = Object.values(state.annotations).filter((a) => a.starred);
  note.textContent = starred.length
    ? `${starred.length} starred record(s)`
    : "No starred records yet.";
  const seq = ++notebookSeq;
  if (!starred.length) {
    list.innerHTML = "";
    return;
  }
  const entries = await Promise.all(
    starred.map(async (annotation) => ({
      annotation,
      event: await starredEvent(annotation.session_id, annotation.record_id),
    })),
  );
  if (seq !== notebookSeq) return;
  entries.sort((a, b) => {
    const ta = a.event && a.event.ts != null ? a.event.ts : -Infinity;
    const tb = b.event && b.event.ts != null ? b.event.ts : -Infinity;
    return tb - ta;
  });
  list.innerHTML = "";
  entries.forEach(({ annotation, event }) => {
    const sid = annotation.session_id;
    const rid = String(annotation.record_id);
    const li = document.createElement("li");
    li.className = "starred-row";
    li.dataset.sid = sid;
    li.dataset.rid = rid;
    li.title = "Open this record in the Events view";
    const ev = event || {};
    const label = labelOf(sid) || sid.slice(0, 8);
    const when = ev.ts != null ? fmtTs(ev.ts) : ev.time || "time unknown";
    const eid = ev.event_id != null ? `EID ${ev.event_id}` : "event";
    const message =
      (ev.message || "").trim().slice(0, 140) || "Event detail unavailable";
    const title = document.createElement("span");
    title.className = "starred-title";
    title.textContent = `${eid} · ${label}`;
    const meta = document.createElement("span");
    meta.className = "starred-meta";
    meta.textContent = `${when} · #${rid}`;
    const msg = document.createElement("span");
    msg.className = "starred-msg";
    msg.textContent = message;
    const body = document.createElement("span");
    body.className = "starred-body";
    body.appendChild(title);
    body.appendChild(meta);
    body.appendChild(msg);
    if (annotation.note) {
      const draft = document.createElement("span");
      draft.className = "starred-note";
      draft.textContent = annotation.note;
      body.appendChild(draft);
    }
    const unstar = document.createElement("button");
    unstar.type = "button";
    unstar.className = "starred-unstar";
    unstar.textContent = "★";
    unstar.title = "Remove this star";
    unstar.onclick = async (e) => {
      e.stopPropagation();
      const ok = await writeAnnotation(
        sid,
        rid,
        { starred: false, note: annotation.note || "" },
        false,
      );
      if (ok) {
        renderTable(state.allEvents);
        renderNoteStrip();
        noteStatus("Removed from notebook");
      }
    };
    li.appendChild(unstar);
    li.appendChild(body);
    li.onclick = () => jumpToRecord(sid, rid);
    list.appendChild(li);
  });
}

function renderSavedSearches() {
  const ul = document.getElementById("saved-search-list");
  if (!ul) return;
  ul.innerHTML = "";
  if (!state.savedSearches.length) {
    ul.innerHTML = '<li class="rail-note">No saved searches.</li>';
    return;
  }
  state.savedSearches.forEach((s) => {
    const li = document.createElement("li");
    li.className = "saved-search";
    const apply = document.createElement("button");
    apply.type = "button";
    apply.className = "saved-search-name";
    apply.textContent = s.name;
    apply.title = s.filter;
    apply.onclick = () => applySavedSearch(s.filter);
    const del = document.createElement("button");
    del.type = "button";
    del.className = "saved-search-del";
    del.textContent = "×";
    del.title = "Delete this saved search";
    del.onclick = () => deleteSavedSearch(s.name);
    li.appendChild(apply);
    li.appendChild(del);
    ul.appendChild(li);
  });
}

function applySavedSearch(filter) {
  const input = document.getElementById("search-input");
  input.value = filter || "";
  applyQuery();
}

function savedSearchStatus(text) {
  const el = document.getElementById("saved-search-status");
  if (el) el.textContent = text || "";
}

async function saveSearch() {
  if (!state.caseId) return;
  const nameEl = document.getElementById("saved-search-name");
  const name = (nameEl.value || "").trim();
  const filter = document.getElementById("search-input").value.trim();
  if (!name) {
    savedSearchStatus("Name this search first.");
    nameEl.focus();
    return;
  }
  if (!filter) {
    savedSearchStatus("Enter a query to save.");
    return;
  }
  const res = await api(`/api/cases/${state.caseId}/saved-searches`, {
    method: "PUT",
    body: JSON.stringify({ name, filter }),
  });
  if (!res.ok) {
    savedSearchStatus(res.body.error || "Could not save the search.");
    return;
  }
  state.savedSearches = res.body.saved_searches || [];
  nameEl.value = "";
  savedSearchStatus("Saved.");
  renderSavedSearches();
}

async function deleteSavedSearch(name) {
  if (!state.caseId) return;
  const res = await api(
    `/api/cases/${state.caseId}/saved-searches/${encodeURIComponent(name)}`,
    { method: "DELETE" },
  );
  if (!res.ok) {
    savedSearchStatus(res.body.error || "Could not delete the saved search.");
    return;
  }
  state.savedSearches = res.body.saved_searches || [];
  renderSavedSearches();
}

// ===========================================================================
// TIMEZONE (labels only: the log facts themselves are never rewritten)
// ===========================================================================

function applyTimezoneUi() {
  const title = tzIsLocal() ? "Local" : "UTC";
  document.getElementById("tz-btn").textContent = title;
  document.getElementById("time-zone-label").textContent = title.toUpperCase();
}

async function toggleTimezone() {
  if (!state.caseId) return;
  const zone = tzIsLocal()
    ? "UTC"
    : "local " + (Intl.DateTimeFormat().resolvedOptions().timeZone || "local");
  state.caseTimezone = zone;
  applyTimezoneUi();
  await api(`/api/cases/${state.caseId}`, {
    method: "PUT",
    body: JSON.stringify({ timezone: zone }),
  });
  if (state.viewAll) {
    loadOverview();
    loadEvents();
  } else if (state.sessionId) {
    loadSummary(state.sessionId);
    loadEvents();
  }
  if (state.selectedFull) renderDetail(state.selectedFull);
}

// ===========================================================================
// THEME
// ===========================================================================

function currentTheme() {
  try {
    return localStorage.getItem(THEME_KEY) === "light" ? "light" : "dark";
  } catch (e) {
    return "dark";
  }
}

function applyTheme(theme) {
  const light = theme === "light";
  document.body.classList.toggle("light", light);
  const btn = document.getElementById("theme-btn");
  if (btn) {
    // The icon shows the mode you switch to, not the one you are in.
    btn.textContent = light ? "☾" : "☀";
    btn.setAttribute(
      "aria-label",
      light ? "Switch to the dark theme" : "Switch to the light theme",
    );
  }
  try {
    localStorage.setItem(THEME_KEY, light ? "light" : "dark");
  } catch (e) {
    /* private mode: the toggle still works for this page */
  }
}

function toggleTheme() {
  applyTheme(currentTheme() === "light" ? "dark" : "light");
}

// ===========================================================================
// RIGHT RAIL: hide / show, remembered across reloads
// ===========================================================================

const RAIL_PREF = "evtxRailHidden";

function setRailHidden(hidden) {
  const hide = !!hidden;
  document.body.classList.toggle("rail-hidden", hide);
  try {
    localStorage.setItem(RAIL_PREF, hide ? "1" : "0");
  } catch (e) {
    /* private mode: the toggle still works for this page */
  }
}

function railHiddenPreference() {
  try {
    return localStorage.getItem(RAIL_PREF) === "1";
  } catch (e) {
    return false;
  }
}

// ===========================================================================
// KEYBOARD: one plain-key map, no browser collisions
// ===========================================================================
// Plain keys are deliberate: Alt+arrows are browser history, Alt+E / Alt+F open
// the browser menu, and Ctrl+G is find-next. Nothing here shadows a browser
// binding, and every shortcut is ignored while typing or while a dialog is up.

const SHORTCUTS = [
  ["/", "Search query"],
  ["I", "Event ID filter"],
  ["R", "Source filter"],
  ["S", "Star the selected record"],
  ["[  ]", "Previous / next evidence"],
  ["1 – 9", "Evidence by number"],
  ["A", "All evidence"],
  ["←  →", "Previous / next page"],
  ["G", "Go to page"],
  ["E F C P L", "Events, findings, flow, tree, sessions"],
  ["J K", "Next / previous finding"],
  ["T", "Light / dark theme"],
  ["Z", "Timestamp timezone"],
  ["W", "Close case"],
];

function renderShortcutGuide() {
  const list = document.getElementById("shortcut-list");
  if (!list) return;
  list.innerHTML = SHORTCUTS.map(
    ([keys, label]) =>
      `<div class="shortcut-row"><dt>${escHtml(keys)}</dt><dd>${escHtml(label)}</dd></div>`,
  ).join("");
}

// The guide starts collapsed on every open: it is a reference, not chrome.
function applyShortcutGuide(expanded) {
  const hint = document.getElementById("shortcut-hint");
  if (!hint) return;
  hint.classList.toggle("collapsed", !expanded);
  document
    .getElementById("shortcut-toggle")
    .setAttribute("aria-expanded", expanded ? "true" : "false");
}

function toggleShortcutGuide() {
  const hint = document.getElementById("shortcut-hint");
  const expanded = hint.classList.contains("collapsed");
  applyShortcutGuide(expanded);
}

function isTypingTarget(target) {
  if (!target) return false;
  const tag = target.tagName;
  return (
    tag === "INPUT" ||
    tag === "TEXTAREA" ||
    tag === "SELECT" ||
    target.isContentEditable
  );
}

function blockingOverlayOpen() {
  return [
    "goto-overlay",
    "export-overlay",
    "mcp-overlay",
    "confirm-overlay",
    "browse-overlay",
    "add-evidence-overlay",
  ].some((id) => {
    const el = document.getElementById(id);
    return el && (el.classList.contains("open") || el.style.display === "flex");
  });
}

function focusSearchInput(id) {
  if (state.view !== "events") setView("events");
  const input = document.getElementById(id);
  if (!input) return;
  input.focus();
  input.select();
}

document.addEventListener("keydown", (e) => {
  if (e.altKey || e.ctrlKey || e.metaKey) return;
  if (!state.caseId) return;
  if (isTypingTarget(e.target)) return;
  if (e.target && e.target.id === "detail-splitter") return;
  if (blockingOverlayOpen()) return;
  if (e.key === "Escape") return;

  const key = e.key;
  const lower = key.toLowerCase();

  if (key === "/") {
    e.preventDefault();
    focusSearchInput("search-input");
    return;
  }
  if (lower === "i") {
    e.preventDefault();
    focusSearchInput("eid-filter");
    return;
  }
  if (lower === "r") {
    e.preventDefault();
    focusSearchInput("src-filter");
    return;
  }
  if (lower === "s") {
    e.preventDefault();
    toggleStar();
    return;
  }

  if (key === "[") {
    e.preventDefault();
    cycleEvidence(-1);
    return;
  }
  if (key === "]") {
    e.preventDefault();
    cycleEvidence(1);
    return;
  }
  if (/^[1-9]$/.test(key)) {
    const ev = state.evidence[Number(key) - 1];
    if (ev) {
      if (state.viewAll) setViewAll(false);
      activateEvidence(ev.id);
    }
    return;
  }

  if (lower === "a") return setViewAll(!state.viewAll);
  if (lower === "t") return toggleTheme();
  if (lower === "z") return toggleTimezone();
  if (lower === "w") return requestCloseCase();
  if (lower === "e") return setView("events");
  if (lower === "f") return setView("findings");
  if (lower === "c") return setView("flow");
  if (lower === "p") return setView("tree");
  if (lower === "l") return setView("sessions");
  if (lower === "j") {
    e.preventDefault();
    return cycleFinding(1);
  }
  if (lower === "k") {
    e.preventDefault();
    return cycleFinding(-1);
  }

  // Paging only makes sense over the event table.
  if (state.view !== "events") return;
  if (key === "ArrowRight") {
    e.preventDefault();
    goPage(state.page + 1);
  } else if (key === "ArrowLeft") {
    e.preventDefault();
    goPage(state.page - 1);
  } else if (lower === "g") {
    e.preventDefault();
    openGotoPage();
  }
});

// ===========================================================================
// M3 VIEWS: findings, case flow (correlation + pins), process tree
// ===========================================================================

const EVENT_ONLY_IDS = [
  "sidebar",
  "toolbar",
  "event-table-wrap",
  "pagination",
  "timeline-panel",
  "range-bar",
  "query-chips",
  "detail-splitter",
  "detail-panel",
];

function setView(view) {
  state.view = view;
  document
    .querySelectorAll(".view-btn")
    .forEach((b) => b.classList.toggle("active", b.dataset.view === view));
  const events = view === "events";
  EVENT_ONLY_IDS.forEach((id) => {
    const el = document.getElementById(id);
    if (!el) return;
    if (!events) {
      el.style.display = "none";
      return;
    }
    if (id === "timeline-panel") applyVolumeVisibility();
    else if (id === "range-bar") syncRangeBar();
    else if (id === "query-chips")
      renderQueryChips(state.query ? state.query.chips : []);
    else el.style.removeProperty("display");
  });
  ["findings", "flow", "tree", "sessions"].forEach((name) => {
    const panel = document.getElementById(name + "-view");
    if (panel) panel.style.display = view === name ? "flex" : "none";
  });
  if (view === "findings") loadFindings();
  if (view === "flow") {
    loadFlow();
    renderPinned();
  }
  if (view === "tree") loadTree();
  if (view === "sessions") loadLogonSessions();
}

function refreshActiveView() {
  if (state.view === "findings") loadFindings();
  if (state.view === "flow") {
    loadFlow();
    renderPinned();
  }
  if (state.view === "tree") loadTree();
  if (state.view === "sessions") loadLogonSessions(true);
}

function cycleFinding(step) {
  if (state.view !== "findings") setView("findings");
  const cards = [...document.querySelectorAll("#findings-list .finding-card")];
  if (!cards.length) return;
  state.findingIndex =
    ((state.findingIndex ?? -1) + step + cards.length) % cards.length;
  cards.forEach((card, i) =>
    card.classList.toggle("current", i === state.findingIndex),
  );
  cards[state.findingIndex].scrollIntoView({ block: "nearest" });
}

// ---- Findings ------------------------------------------------------------

async function loadFindings() {
  if (!state.caseId) return;
  const status = document.getElementById("findings-status");
  const list = document.getElementById("findings-list");
  const scope = document.getElementById("findings-scope");
  document.getElementById("findings-scope").textContent = state.viewAll
    ? "all evidence"
    : labelOf(state.sessionId);
  if (!state.viewAll && !state.sessionId) return;
  status.textContent = "Loading…";
  const url = state.viewAll
    ? `/api/cases/${state.caseId}/findings`
    : `/findings/${state.sessionId}`;
  let response;
  try {
    response = await fetch(url, { cache: "no-store" });
  } catch (e) {
    status.textContent = "Server unreachable";
    return;
  }
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    status.textContent = body.error || "Evidence not parsed yet";
    list.innerHTML = "";
    document.getElementById("findings-count").textContent = "";
    return;
  }
  const findings = body.findings || [];
  document.getElementById("findings-count").textContent = findings.length
    ? String(findings.length)
    : "";
  status.textContent = `${findings.length} finding${findings.length === 1 ? "" : "s"} · rules ${body.rules_version}`;
  list.innerHTML = "";
  state.findingIndex = -1;
  if (!findings.length) {
    list.innerHTML =
      '<div class="view-note">No rule matched these records. That is not a clean bill of health.</div>';
    return;
  }
  findings.forEach((finding) => list.appendChild(findingCard(finding)));
}

function findingCard(finding) {
  const card = document.createElement("div");
  card.className = "finding-card prio-" + finding.priority;
  const mitre = (finding.mitre || [])
    .map((m) => `<span class="mitre">${escHtml(m)}</span>`)
    .join("");
  const label = finding.label
    ? `<span class="ev-badge">${escHtml(finding.label)}</span>`
    : "";
  card.innerHTML = `
<div class="finding-top">
  <span class="prio prio-${escHtml(finding.priority)}">${escHtml(finding.priority)}</span>
  <span class="finding-title">${escHtml(finding.title)}</span>
  <span class="finding-rule">${escHtml(finding.rule_id)}</span>
</div>
<div class="finding-summary">${escHtml(finding.summary)}</div>
<div class="finding-meta">
  ${mitre}
  ${label}
  <span>${finding.evidence.length}${finding.evidence_truncated ? "+" : ""} record(s)</span>
</div>
<div class="finding-why">${escHtml(finding.rationale)}</div>`;
  card.onclick = () => {
    const sid = finding.session_id || state.sessionId;
    const rid = (finding.evidence || [])[0];
    if (rid) jumpToRecord(sid, rid);
  };
  return card;
}

// True when the Events view can show this record without changing the active
// evidence, the all-evidence mode or the current filters.
function eventRowFor(sid, rid) {
  return [...document.querySelectorAll("#event-tbody tr")].find(
    (tr) =>
      tr.dataset.recordId === String(rid) &&
      (!sid || tr.dataset.sessionId === String(sid)),
  );
}

function clearFiltersForJump() {
  document.getElementById("search-input").value = "";
  document.querySelectorAll(".lvl-check").forEach((c) => {
    c.checked = true;
  });
  document.getElementById("eid-filter").value = "";
  document.getElementById("src-filter").value = "";
  document.getElementById("notable-filter").checked = false;
  updateFilterClearButtons();
  state.query = null;
  state.search = "";
  state.levelFilter = [];
  state.noLevels = false;
  state.eidFilter = "";
  state.srcFilter = "";
  state.notableOnly = false;
  state.timeFrom = null;
  state.timeTo = null;
  state.page = 1;
  renderQueryChips([]);
  updateTimeRangeUI();
}

// Opens one record in the Events view: switch evidence if needed, load the
// page that contains it, select its row and scroll it into view. The same
// path backs findings, case flow, the process tree, logon sessions and the
// notebook, so a clicked pointer always lands on the log line itself.
async function jumpToRecord(sid, rid) {
  if (!sid || rid == null || !state.caseId) return;
  const recordId = String(rid);
  await flushNoteDraft();
  setView("events");
  if (state.viewAll) setViewAll(false);

  const live = state.live[sid];
  if (sid !== state.sessionId) {
    state.sessionId = sid;
    state.page = 1;
    state.selectedEvent = null;
    state.selectedFull = null;
    state.selectedSessionId = null;
    state.selectedLabel = "";
    renderEvidenceTabs();
    renderRail();
    persistUiState();
    if (live && live.status === "ready") loadSummary(sid);
  }

  state.focusRecord = { sid, rid: recordId };
  await loadEvents();
  let row = eventRowFor(sid, recordId);
  if (!row) {
    // The active filters hide the record; navigation wins over the filter.
    clearFiltersForJump();
    state.focusRecord = { sid, rid: recordId };
    await loadEvents();
    row = eventRowFor(sid, recordId);
  }
  state.focusRecord = null;

  const event =
    state.allEvents.find(
      (ev) =>
        String(ev.record_id) === recordId &&
        (!sid || String(ev.session_id || state.sessionId) === String(sid)),
    ) || null;
  if (row && event) {
    await selectEvent(event, row);
    row.scrollIntoView({ block: "center", behavior: "smooth" });
    return;
  }

  // The record is on a page the table cannot reach (evidence still parsing,
  // unusual filters). Still open its detail so the click is never a no-op.
  let response;
  try {
    response = await fetch(`/event_detail/${sid}/${recordId}`, {
      cache: "no-store",
    });
  } catch (e) {
    return;
  }
  if (!response.ok) return;
  const detail = await response.json();
  state.selectedEvent = null;
  state.selectedFull = detail;
  state.selectedSessionId = sid;
  state.selectedLabel = labelOf(sid);
  renderDetail(detail);
  renderNoteStrip();
}

// ---- Case flow -----------------------------------------------------------

async function loadFlow() {
  if (!state.caseId) return;
  const status = document.getElementById("flow-status");
  const list = document.getElementById("flow-list");
  const windowSeconds =
    Number(document.getElementById("flow-window").value) || 300;
  status.textContent = "Joining evidence…";
  let response;
  try {
    response = await fetch(`/api/cases/${state.caseId}/correlate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ window_seconds: windowSeconds }),
    });
  } catch (e) {
    status.textContent = "Server unreachable";
    return;
  }
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    status.textContent = body.error || "Correlation failed";
    list.innerHTML = "";
    return;
  }
  const links = body.links || [];
  status.textContent = `${links.length} candidate link${links.length === 1 ? "" : "s"}${body.truncated ? " (capped)" : ""} · ±${windowSeconds}s`;
  list.innerHTML = "";
  if (!links.length) {
    list.innerHTML =
      '<div class="view-note">No shared value in this window. Widen it, or the evidence does not overlap.</div>';
    return;
  }
  links.forEach((link) => list.appendChild(flowRow(link)));
}

function flowRow(link) {
  const row = document.createElement("div");
  row.className = "flow-row";
  row.title = "Hypothesis — open the target record";
  const from = document.createElement("div");
  from.className = "flow-side";
  from.innerHTML = `<span class="ev-badge">${escHtml(link.from.label)}</span><span class="flow-time">${escHtml(fmtTs(link.from.ts))}</span><span class="flow-eid">${link.from.event_id}</span>`;
  const middle = document.createElement("div");
  middle.className = "flow-arrow";
  middle.innerHTML = `→ <span class="flow-delta">Δ${link.delta_seconds}s</span>`;
  const to = document.createElement("div");
  to.className = "flow-side";
  to.innerHTML = `<span class="ev-badge">${escHtml(link.to.label)}</span><span class="flow-time">${escHtml(fmtTs(link.to.ts))}</span><span class="flow-eid">${link.to.event_id}</span>`;
  const reason = document.createElement("div");
  reason.className = "flow-reason";
  reason.textContent = link.reason;
  const pin = document.createElement("button");
  pin.type = "button";
  pin.className = "rail-btn pin-btn";
  pin.textContent = "Pin";
  pin.title = "Keep this link in the case manifest";
  pin.onclick = (e) => {
    e.stopPropagation();
    pinLink(link, pin);
  };
  row.appendChild(from);
  row.appendChild(middle);
  row.appendChild(to);
  row.appendChild(reason);
  row.appendChild(pin);
  row.onclick = () => jumpToRecord(link.to.session_id, link.to.record_id);
  return row;
}

async function pinLink(link, button) {
  const res = await api(`/api/cases/${state.caseId}/pinned-links`, {
    method: "PUT",
    body: JSON.stringify({
      from: {
        session_id: link.from.session_id,
        record_id: Number(link.from.record_id),
      },
      to: {
        session_id: link.to.session_id,
        record_id: Number(link.to.record_id),
      },
      reason: link.reason,
    }),
  });
  if (!res.ok) {
    document.getElementById("flow-status").textContent =
      res.body.error || "Pin failed";
    return;
  }
  state.pinnedLinks = res.body.pinned_links || [];
  renderPinned();
  if (button) {
    button.textContent = "Pinned";
    button.disabled = true;
  }
}

function renderPinned() {
  const list = document.getElementById("pinned-list");
  if (!list) return;
  const count = document.getElementById("pinned-count");
  if (count) {
    count.textContent = state.pinnedLinks.length
      ? `${state.pinnedLinks.length} pinned`
      : "";
  }
  list.innerHTML = "";
  if (!state.pinnedLinks.length) {
    list.innerHTML =
      '<li class="view-note">Nothing pinned. Pin a link to keep it with the case.</li>';
    return;
  }
  state.pinnedLinks.forEach((pin, index) => {
    const row = document.createElement("li");
    row.className = "pinned-row";
    const text = document.createElement("div");
    text.className = "pinned-text";
    text.textContent = `${labelOf(pin.from.session_id)} #${pin.from.record_id} → ${labelOf(pin.to.session_id)} #${pin.to.record_id} — ${pin.reason}`;
    const del = document.createElement("button");
    del.type = "button";
    del.className = "saved-search-del";
    del.textContent = "×";
    del.title = "Remove this pin";
    del.onclick = (e) => {
      e.stopPropagation();
      unpin(index);
    };
    row.appendChild(text);
    row.appendChild(del);
    row.onclick = () => jumpToRecord(pin.to.session_id, String(pin.to.record_id));
    list.appendChild(row);
  });
}

async function unpin(index) {
  const res = await api(`/api/cases/${state.caseId}/pinned-links/${index}`, {
    method: "DELETE",
  });
  if (!res.ok) {
    document.getElementById("flow-status").textContent =
      res.body.error || "Could not remove the pin";
    return;
  }
  state.pinnedLinks = res.body.pinned_links || [];
  renderPinned();
}

// ---- Process tree --------------------------------------------------------

async function loadTree() {
  if (!state.sessionId) return;
  const status = document.getElementById("tree-status");
  const list = document.getElementById("tree-list");
  const scope = document.getElementById("tree-scope");
  scope.textContent = labelOf(state.sessionId);
  status.textContent = "Building…";
  let response;
  try {
    response = await fetch(`/process_tree/${state.sessionId}`, {
      cache: "no-store",
    });
  } catch (e) {
    status.textContent = "Server unreachable";
    return;
  }
  const tree = await response.json().catch(() => ({}));
  if (!response.ok) {
    status.textContent = tree.error || "Evidence not parsed yet";
    list.innerHTML = "";
    return;
  }
  list.innerHTML = "";
  if (!tree.available) {
    status.textContent = "Unavailable";
    list.innerHTML = `<div class="view-note">${escHtml(tree.note)}</div>`;
    return;
  }
  status.textContent =
    tree.note + (tree.truncated ? " Showing the first 500 nodes." : "");

  const byId = new Map((tree.nodes || []).map((node) => [node.id, node]));
  const children = new Map((tree.nodes || []).map((node) => [node.id, []]));
  (tree.edges || []).forEach((edge) => {
    const bucket = children.get(edge.parent);
    if (bucket) bucket.push(edge.child);
  });
  const seen = new Set();
  const render = (id, depth) => {
    if (seen.has(id)) return;
    seen.add(id);
    const node = byId.get(id);
    if (!node) return;
    const row = document.createElement("div");
    row.className = "tree-row" + (node.parent_status === "orphan" ? " orphan" : "");
    row.style.paddingLeft = 8 + depth * 18 + "px";
    const end = node.end_ts ? " → " + fmtTs(node.end_ts) : "";
    row.innerHTML = `<span class="tree-name">${escHtml(node.process || "(unknown)")} · PID ${escHtml(node.pid)}</span><span class="tree-meta">${escHtml(node.user)} · ${escHtml(fmtTs(node.start_ts))}${escHtml(end)}</span>${node.command_line ? `<span class="tree-cmd">${escHtml(node.command_line)}</span>` : ""}${node.parent_status === "orphan" ? `<span class="tree-note">${escHtml(node.parent_note)}</span>` : ""}`;
    row.onclick = () => jumpToRecord(state.sessionId, node.record_id);
    list.appendChild(row);
    (children.get(id) || []).forEach((child) => render(child, depth + 1));
  };
  (tree.nodes || [])
    .filter((node) => node.parent_status !== "attached")
    .forEach((node) => render(node.id, 0));
  (tree.nodes || []).forEach((node) => {
    if (!seen.has(node.id)) render(node.id, 0);
  });
}

// INIT
setRailHidden(railHiddenPreference());
renderShortcutGuide();
applyShortcutGuide(false);
loadMcpStatus();
loadColumnPrefs();
applyColumnVisibility();
loadVolumePref();
applyVolumeVisibility();
updateSortIndicators();
applyTheme(currentTheme());
showWelcome();
