# HTTP API

All endpoints return JSON unless noted. The server binds to `127.0.0.1:5001` by
default (`EVTXWB_PORT` and `HOST` override that).

> The UI and these REST endpoints have **no authentication**. Keep `HOST` on
> loopback. Only `/mcp` is token-gated — see [MCP.md](MCP.md).

**There is no upload endpoint.** Evidence is a reference to an `.evtx` file that
already exists at a path inside the configured evidence roots. The workbench
never copies, writes or deletes those files.

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Serves `index.html` |
| `GET` | `/style.css` | UI stylesheet from `src/style.css` |
| `GET` | `/app.js` | UI script from `src/app.js` |
| `POST` | `/api/cases` | New case from `title` + `path` (one evidence) |
| `POST` | `/api/cases/import` | Import an exported `case.json`; paths and hashes are re-checked |
| `GET` | `/api/cases` | Case list with a summary row per case |
| `GET` | `/api/cases/<case_id>` | Manifest plus live parse state |
| `PUT` | `/api/cases/<case_id>` | Title, timezone, `ui_state`, evidence labels |
| `DELETE` | `/api/cases/<case_id>` | Delete manifest + sessions; **evidence files stay** |
| `POST` | `/api/cases/<case_id>/open` | Verify hashes, re-parse, return the case |
| `POST` | `/api/cases/<case_id>/close` | Drop sessions; the manifest stays |
| `POST` | `/api/cases/<case_id>/evidence` | Add evidence by `path` |
| `DELETE` | `/api/cases/<case_id>/evidence/<eid>` | Remove the reference + session |
| `POST` | `/api/cases/<case_id>/export` | Write CSV / JSONL / case JSON into the case directory |
| `GET` | `/api/cases/<case_id>/events` | Events merged across every ready evidence, each row labelled |
| `GET` | `/api/cases/<case_id>/overview` | Merged totals, level counts and one timeline |
| `PUT` | `/api/cases/<case_id>/annotations` | Star / tag / note one record |
| `PUT` | `/api/cases/<case_id>/saved-searches` | Save a named filter |
| `DELETE` | `/api/cases/<case_id>/saved-searches/<name>` | Delete a saved search |
| `GET` | `/status/<session_id>` | Progress, phase, counts, parse issues |
| `GET` | `/summary/<session_id>` | Totals, level counts, top sources, top event IDs, timeline |
| `GET` | `/events/<session_id>` | Filtered, paginated events |
| `GET` | `/event_detail/<session_id>/<record_id>` | Full event with `data` and `raw_xml` |
| `GET` | `/logon_sessions/<session_id>` | 4624/4634 pairs plus paired/open counts |
| `GET` | `/export/<session_id>` | Streamed CSV of the filtered result set |
| `GET` | `/api/mcp/status` | MCP state: `enabled`, `url`, `token_masked`, `tool_count`, `prompt_count`, catalog/findings versions, optional `blocked_reason` |
| `POST` | `/api/mcp/enable` | Turns MCP on; returns the full token once |
| `POST` | `/api/mcp/disable` | Turns MCP off and drops MCP sessions |
| `POST` | `/api/mcp/rotate` | Rotates the token; returns the new one once |
| `POST` | `/api/mcp/reveal` | Re-shows the current token without rotating it |
| `POST` | `/mcp` | MCP Streamable HTTP endpoint (bearer token required) |

`session_id` **is** the evidence id from the case manifest, so every row can be
traced back to the manifest entry it came from.

## Cases

Create a case from a path:

```bash
curl -X POST http://127.0.0.1:5001/api/cases \
  -H 'Content-Type: application/json' \
  -d '{"title":"INC-2026-0142","path":"/home/ana/evidence/Security.evtx"}'
```

The path is checked before anything is written: it must be absolute (a leading
`~` is expanded), end in `.evtx`, be a regular readable file, resolve — after
symlinks — inside an evidence root, and fit `EVTXWB_MAX_FILE`. The file is then
hashed and the reference is stored; parsing starts in the background.

Rejections carry a machine-readable `kind` and the reason:

```json
{
  "error": "evidence path /tmp/x/Security.evtx is outside the allowed roots (/home/ana); set EVTXWB_EVIDENCE_ROOTS to widen them",
  "kind": "forbidden",
  "allowed_roots": ["/home/ana"]
}
```

| `kind` | Status | Cause |
|---|---|---|
| `invalid` | 400 | Not absolute, not `.evtx`, missing, unreadable, a directory, or already in the case |
| `forbidden` | 403 | Path (or its symlink target) outside the evidence roots; foreign `Origin` |
| `too_large` | 413 | File above `EVTXWB_MAX_FILE` |
| `conflict` | 409 | A quota is full; a `TAMPER` blocked a parse |
| `unprocessable` | 422 | `case.json` has an unknown `schema_version` or does not match v1 |
| `not_found` | 404 | No such case, evidence or saved search |

`POST /api/cases/<id>/open` re-hashes every evidence file. A file whose bytes
changed gets `parse.status = "tampered"` and is **not** parsed; a missing file
gets `"missing"`; a path that now resolves outside the roots gets
`"untrusted_path"`. Nothing is repaired automatically and no stale session is
kept.

`DELETE /api/cases/<id>` removes the case directory only. The response states
this explicitly:

```json
{
  "deleted": "…uuid…",
  "evidence_files_deleted": 0,
  "evidence_paths_kept": ["/home/ana/evidence/Security.evtx"]
}
```

All case writes apply the same `Origin` rule as `/mcp`: a foreign browser origin
gets `403`, requests without `Origin` (curl) pass.

`POST /api/cases/import` takes the body of an exported `case.json` (schema v1).
The manifest is untrusted: the case id must be a free UUID, every evidence path
must still be absolute and inside an allowlist root, and every hash is recomputed.
A mismatch imports the evidence as `tampered` and does not parse it; a relative
path, duplicate evidence, unknown schema version or existing case id is rejected
with the reason. Annotations, saved searches and pins that reference evidence
missing from the imported manifest are dropped. `case_json` export + import is
the local round-trip; absolute paths are not portable across machines.

## Merged case reads

`/api/cases/<case_id>/events` takes the same parameters as `/events` plus the
evidence filters, and returns rows from **every** parsed evidence of the case,
oldest first unless `sort`/`dir` say otherwise. Each row carries its own
`session_id` and evidence `label`, so a row can always be traced back to the
manifest entry it came from:

```json
{
  "total": 22,
  "page": 1,
  "per_page": 2,
  "pages": 11,
  "events": [
    {
      "session_id": "…evidence id…",
      "label": "SRV01",
      "record_id": "5278",
      "event_id": 4624,
      "level": "Information",
      "time": "2019-02-13 15:14:52",
      "ts": 1550070892,
      "source": "Microsoft-Windows-Security-Auditing",
      "channel": "Security",
      "computer": "PC02.example.corp",
      "task": "12544",
      "message": "…",
      "notable": true
    }
  ],
  "sessions": [
    { "id": "…", "label": "DC01", "status": "ready", "total": 3 },
    { "id": "…", "label": "SRV01", "status": "ready", "total": 19 }
  ]
}
```

`sessions[].total` is the number of events in that evidence matching the same
filters, whether or not its rows fit on the page. Evidence that is not parsed
yet reports `parsing` (or `tampered` / `missing` / `untrusted_path`) and matches
nothing; the request is still `200`, so the UI can show the status.

`/api/cases/<case_id>/overview` returns `total`, `errors`, `level_counts`, a
single merged `timeline` (bucket chosen to stay near 120 columns) and the same
`sessions` array:

```json
{
  "total": 22,
  "errors": 0,
  "level_counts": { "Critical": 0, "Error": 0, "Warning": 0, "Information": 22, "Verbose": 0 },
  "timeline": { "bucket": 413222, "start": 1550070892, "end": 1599657507, "buckets": [ … ] },
  "sessions": [ … ]
}
```

## Findings, process tree and case flow

`GET /findings/<session_id>` returns the shared rule engine's output — the exact
object the MCP `find_findings` tool uses, so the UI cannot drift from what an
agent sees:

```json
{
  "session_id": "…",
  "rules_version": "2026-11.1",
  "rules_are_complete": false,
  "available_rules": ["audit_log_cleared", "encoded_command", "…"],
  "findings": [
    {
      "rule_id": "audit_log_cleared",
      "title": "Audit log cleared",
      "priority": "critical",
      "summary": "1 matching event for rule audit_log_cleared at 2020-07-22 20:29:27 UTC",
      "rationale": "Someone cleared an event log. Everything just before this record is the interesting part.",
      "mitre": ["T1070.001"],
      "count": 1,
      "first_ts": 1595454567,
      "last_ts": 1595454567,
      "evidence": [137222],
      "evidence_truncated": false
    }
  ]
}
```

`rules_are_complete` is always `false`: the rules are a starting point, and the
payload says so instead of leaving it to UI copy.

`GET /api/cases/<case_id>/findings` runs the same evaluator on every ready
evidence, tags each row with `session_id` + `label`, sorts by priority then
count, and caps at 100 with `total` / `truncated`:

```json
{
  "rules_version": "2026-11.1",
  "rules_are_complete": false,
  "total": 1,
  "truncated": false,
  "sessions": [ … ],
  "findings": [ { "session_id": "…", "label": "DC01", "rule_id": "audit_log_cleared", … } ]
}
```

`GET /process_tree/<session_id>` builds a 4688/4689 tree. `available: false`
means the log has no 4688 events, and `note` says process auditing may be off —
an empty tree is never presented as "nothing ran". A parent that is absent, or
whose PID was reused (the process using it started after the child), becomes an
`orphan` with a `parent_note`; it is not guessed. Nodes cap at 500 and
`truncated` reports it.

`POST /api/cases/<case_id>/correlate` joins records from **different** evidence
on shared values. Body, all optional:

```json
{
  "window_seconds": 300,
  "keys": ["user", "ip", "computer", "logon_id", "process"],
  "session_ids": ["…"]
}
```

`window_seconds` is clamped to `1…86400`; `keys` defaults to those five. Every
link carries its `key`, `delta_seconds` and `"hypothesis": true`. This is a
join, not inference: the response never claims one record caused another.
Same-evidence pairs are skipped by design and the result caps at 200 links.

```json
{
  "case_id": "…",
  "window_seconds": 300,
  "keys": ["user", "ip", "computer", "logon_id", "process"],
  "hypothesis": true,
  "total": 14,
  "truncated": false,
  "links": [
    {
      "from": { "session_id": "…", "label": "WKS01", "record_id": "137222", "ts": 1599657503, "time": "…", "event_id": 4625, "computer": "…", "user": "IEUser", "ip": "…" },
      "to": { "session_id": "…", "label": "WKS01-copy", "record_id": "137222", … },
      "key": { "name": "user", "value": "IEUser" },
      "delta_seconds": 0,
      "reason": "user=IEUser in both evidence, Δ=0s",
      "hypothesis": true
    }
  ],
  "sessions": [ … ]
}
```

Pins live in the case manifest and survive restarts:

```bash
curl -X PUT http://127.0.0.1:5001/api/cases/<id>/pinned-links \
  -H 'Content-Type: application/json' \
  -d '{"from":{"session_id":"…","record_id":137222},
       "to":{"session_id":"…","record_id":137222},
       "reason":"user=IEUser in both evidence, Δ=0s"}'

curl -X DELETE http://127.0.0.1:5001/api/cases/<id>/pinned-links/0
```

Both return `{ "pinned_links": [ … ], "total": 1 }`. A reference to evidence
that is not in the case is `404`; a blank reason becomes `pinned by analyst`;
pinning the same `from`/`to` pair again replaces its reason instead of
duplicating it. `correlate` and the pin writes obey the same `Origin` rule as
every other case write.

## Export a case

`POST /api/cases/<case_id>/export` writes a file **inside the case directory**
(`…/cases/<case_id>/exports/`, `0700`, file `0600`) and returns its path. It
never streams the body to the agent, never copies an evidence file, and never
writes under an evidence root.

```json
{
  "format": "csv",
  "include_xml": false,
  "csv_delimiter": "comma",
  "session_ids": ["…optional evidence ids…"],
  "filters": { "level": "Error,Critical", "user": "alice" }
}
```

| `format` | Contents |
|---|---|
| `csv` (default) | BOM + header, one row per event: `session_id`, `label`, `event_id`, `level`, `time`, `ts`, `source`, `channel`, `computer`, `task`, `record_id`, `message`, `user`, `ip`, `logon_type`, `process_name`, `command_line`, `notable`, `starred`, `tags`, `note`, `raw_xml`, `raw_xml_error` |
| `jsonl` | One JSON object per line with the same identity fields, `ts`, the full `data` object in document order, and an optional `annotation` object |
| `case_json` | The manifest itself: evidence references + hashes + parse state, annotations, saved searches and pinned links |

`session_ids` selects a subset of evidence; empty means every evidence.
`filters` uses the same names as `/events` and is applied per evidence before
rows are written. `include_xml: true` re-reads each record from its original
chunk and adds `raw_xml` (and `raw_xml_error` on failure) — useful for a small
export, slow on a large one. `csv_delimiter` accepts `comma` (default),
`semicolon`, `tab` or `pipe`; it matters only for `csv`.

The response is metadata, not the file:

```json
{
  "format": "csv",
  "path": "/home/ana/.local/share/evtx_workbench/cases/…/exports/case-20261130-221501-1a2b3c4d.csv",
  "bytes": 41822,
  "events": 195,
  "include_xml": false,
  "evidence_files_written": 0,
  "evidence_paths_copied": 0
}
```

Exports are audit-logged with the case id, path, event count and result. An
unknown `format` is `400`; the filename is generated by the server (never taken
from the request), so a caller cannot traverse out of the case directory.
Deleting the case deletes its exports too; the evidence files stay where they
are.

## Export

`/export/<session_id>` streams CSV of **every** event matching the current
filters (not just the visible page), with a UTF-8 BOM for Excel. It uses the
same columns as the case CSV above, so a per-evidence export and a case export
line up. Pinned links and case annotations appear only in the case export.
Add `delimiter=comma|semicolon|tab|pipe` (default `comma`) to change the field
separator.

## Status

```json
{
  "status": "parsing",
  "percent": 42,
  "parsed": 81123,
  "phase": "parsing",
  "engine": "rust",
  "parse_error_count": 2,
  "parse_issues": [
    { "chunk": 7, "record_id": 91234, "kind": "record_xml", "message": "…" }
  ]
}
```

- `phase` is `queue`, `parsing`, `indexing` or `done`.
- `percent` is `null` until the first chunk is parsed.
- `parse_issues` keeps up to 200 `{chunk, record_id, kind, message}` samples;
  `kind` is `chunk_read`, `chunk_parse`, `record`, `record_xml` or `extract`.
  `parse_error_count` counts every problem, including the ones not sampled.

## `/events` parameters

| Parameter | Type | Description |
|---|---|---|
| `page` | int | Page number (default `1`) |
| `per_page` | int | Rows per page (default `100`) |
| `level` | string | Comma-separated severities |
| `event_id` | string | Comma-separated event IDs |
| `source` | string | Comma-separated provider substrings |
| `computer` | string | Comma-separated computer substrings |
| `channel` | string | Comma-separated channel substrings |
| `user` | string | Comma-separated username substrings |
| `ip` | string | Comma-separated IP substrings |
| `notable` | `1` / `0` | Notable events only |
| `search` | string | Free text; `-term` negates, `/re/` is a case-insensitive regex |
| `from` | epoch seconds | Inclusive time range start |
| `to` | epoch seconds | Inclusive time range end |
| `sort` | string | `level` or `time` |
| `dir` | string | `asc` (default) or `desc` |

Query semantics (AND/OR, negation, regex) are documented in [QUERY.md](QUERY.md).

```bash
curl "http://127.0.0.1:5001/events/<session_id>?level=Error,Critical&event_id=4625&page=1&per_page=100"
```

## Event detail

`/event_detail/<session_id>/<record_id>` returns the normalized fields plus
`data` (EventData key/value pairs) and `raw_xml`, re-rendered from the record's
own chunk. When the record cannot be rendered, the response carries
`raw_xml_error` instead of an empty string.

This endpoint returns the log **as recorded** — no sanitisation. The MCP tools are
the sanitised view; see [MCP.md](MCP.md#untrusted-log-text).

## Logon sessions

`/logon_sessions/<session_id>` pairs 4624 logons with their 4634 logoff by logon
ID and reports `paired`, `open` and `truncated`. Each row has user, logon ID,
logon type, computer, IP, start/end times and duration. Computed once per session
and cached.

## Export

`/export/<session_id>` streams CSV of **every** event matching the current
filters (not just the visible page), with a UTF-8 BOM for Excel.

## Audit log

Case writes, evidence verification, exports and MCP lifecycle actions append one
JSON object per line to the state directory:

```
$XDG_STATE_HOME/evtx_workbench/audit.jsonl      # or ~/.local/state/...
```

`EVTXWB_AUDIT_LOG` overrides the path (tests use a temporary file). The file is
created `0600` in a `0700` directory and is only appended to. Each entry has
`ts`, `action`, `result` (`ok`, `rejected`, `tampered`, `missing`,
`untrusted_path`, `error`) and, where relevant, `case_id`, `evidence_id`,
`path`, `events` and `duration_ms`. **Log text is never copied into the audit
entry** — ids, paths and counts are enough to reconstruct what happened without
carrying another copy of attacker-influenced content.

## MCP control endpoints

`enable`, `disable` and `rotate` accept `POST` without a body and apply the same
Origin rule as `/mcp`: a foreign browser `Origin` gets `403`, so a hostile page
cannot switch the agent gateway on. `/api/mcp/status` is safe to poll.
