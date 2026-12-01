# Case format v1

A case is a **reference** to `.evtx` files that already exist on this machine.
Nothing is uploaded and no copy of an evidence file is made.

```
~/.local/share/evtx_workbench/cases/<case-uuid>/
├── case.json        # mode 0600, directory 0700, atomic write
└── exports/         # mode 0700; files 0600, written by the export endpoint
```

`XDG_DATA_HOME` is honoured; the fallback is `$HOME/.local/share/evtx_workbench/cases`.
An export is a derived file, never a copy of evidence: deleting the case removes
`case.json` and `exports/` together, while the `.evtx` files at the manifest
paths are untouched.

## `case.json`

```json
{
  "schema_version": 1,
  "case_id": "6f1e…",
  "title": "INC-2026-0142",
  "created_at": 1764300000,
  "updated_at": 1764301200,
  "timezone": "UTC",
  "evidence": [
    {
      "id": "b28c…",
      "label": "DC01",
      "path": "/home/ana/evidence/Security.evtx",
      "original_name": "Security.evtx",
      "sha256": "…64 hex…",
      "size": 131072000,
      "added_at": 1764300000,
      "parse": { "status": "ready", "events": 195064, "errors": 0 }
    }
  ],
  "annotations": [
    {
      "session_id": "b28c…",
      "record_id": 4625,
      "starred": true,
      "tags": ["lateral-movement"],
      "note": "burst from 10.20.4.11"
    }
  ],
  "saved_searches": [
    { "name": "4625 burst", "filter": "event_id:4625 -user:svc_backup" }
  ],
  "pinned_links": [
    {
      "from": { "session_id": "b28c…", "record_id": 1 },
      "to": { "session_id": "b28c…", "record_id": 2 },
      "reason": "user=svc_backup sama, Δ=38s"
    }
  ],
  "ui_state": { "open_tabs": ["b28c…"], "active_tab": "b28c…" }
}
```

| Field | Rules |
|---|---|
| `schema_version` | Mandatory. Only `1` is read; anything else is refused with `422` and a message naming both versions. |
| `case_id` | UUID. Must match the directory name, otherwise the case is refused. |
| `title` | 1–200 characters, control characters and ANSI escapes stripped. |
| `timezone` | `UTC` or `local <zone>`; an empty value falls back to `UTC`. |
| `evidence[].id` | UUID; it **is** the `session_id` used by the HTTP API and MCP. |
| `evidence[].path` | Canonical absolute local path. Not portable across machines. |
| `evidence[].sha256` | Taken when the evidence was added; verified again on open and before every parse. |
| `evidence[].parse.status` | `pending`, `parsing`, `ready`, `error`, `tampered`, `missing`, `untrusted_path`. |
| `annotations[].record_id` | Positive integer. `session_id` must be evidence of this case. |
| `saved_searches[].name` | Unique per case; saving the same name replaces the filter. |
| `ui_state` | Tabs that are not evidence of this case are dropped on write. |

## Integrity states

| Status | Meaning | What happens |
|---|---|---|
| `ready` | Hash matches, events are loaded | Parse allowed |
| `tampered` | Bytes changed since `sha256` was recorded | Refused, shown in the UI, nothing repaired |
| `missing` | Path no longer resolves to a file | Refused, the case keeps the entry |
| `untrusted_path` | Path (or symlink target) left the evidence roots | Refused, the user must fix or remove it |
| `error` | The parser failed on a matching file | Error text is kept in the session |

A hash mismatch never silently re-baselines the manifest: re-adding the evidence
is an explicit action.

## Deleting

`DELETE /api/cases/<id>` removes the case directory and its sessions. The files
listed in `evidence[].path` are never touched — the handler never opens them for
writing, and the response reports
`"evidence_files_deleted": 0` with the paths it kept.

## Untrusted input

`annotations`, `saved_searches` and `pinned_links` are written by the analyst,
but the manifest is treated as untrusted: every string goes through the same
sanitizer the MCP layer uses (`native/src/sanitize.rs`) and is length-capped
before it reaches the UI or an agent's context. Import of a foreign `case.json`
is not part of v1.
