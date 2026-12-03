# DR EVTX Workbench

![Rust](https://img.shields.io/badge/Rust-1.7x-orange?style=flat-square&logo=rust)
![Axum](https://img.shields.io/badge/Axum-0.8-black?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Category](https://img.shields.io/badge/Category-Security-red?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Linux-lightgrey?style=flat-square&logo=linux)

**Read Windows Event Logs on Linux, in your browser.** No Windows, no Wine, no
Python, no desktop app — one Rust binary serves the API and a small static UI.

Open a `.evtx` file, see the shape of the log at a glance, narrow it down, read
the original XML, and **hand the same session to a local AI agent over MCP**.

> **Status (M5):** forked from `evtx_viewer` at tag `v0.1.0` with an isolated
> identity (binary, config, port, MCP key). Path-only cases, the Welcome/case
> manager, a multi-evidence workspace, a Findings view, a 4688/4689 process tree,
> cross-evidence case correlation with pins, MCP case tools/resources/prompts,
> CSV/JSONL/case-JSON exports and an append-only audit log are implemented, with
> a CI gate for fmt/clippy/tests/release. Tagging and publishing are manual.

---

## Why this exists

Analysing `.evtx` files on Linux usually means Wine, a Windows VM, or a pile of
CLI tools with different output shapes. This project does the common work
directly in the browser:

- **See the log** — severity mix, top providers, top event IDs, volume over time.
- **Narrow it** — one search box with structured filters, free text, negation, regex.
- **Read one record** — normalized fields, EventData, and the original XML.
- **Get help reading it** — an optional MCP server lets a local agent triage the
  session with 11 read-only tools, a findings-rule engine, and an event-ID catalog.

Built for blue-team triage, DFIR work, CTF/Sherlock practice, and threat hunting.

---

## Highlights

- **Cases, not tabs** — Welcome lists every case on disk; each case holds up to
  eight evidence files referenced by path, with SHA-256 verification on open and
  re-verification before every parse.
- **Evidence tabs and a merged view** — switch evidence without losing filters;
  **All evidence** searches, sorts and builds one timeline across every file, and
  each row names the evidence it came from.
- **Notebook that survives refresh** — star a record, add tags and a note, save a
  search; all of it lives in `case.json`.
- **Findings, not a verdict** — rule cards show priority, ATT&CK id, rationale
  and the record ids behind them, from the same evaluator the MCP agent uses.
- **Case flow across evidence** — join records from different files on user, IP,
  host, logon id or process inside a window; every row is labelled a hypothesis
  and can be pinned to the case with its reason.
- **Process tree from 4688/4689** — parents attach by PID *and* start time, so a
  reused PID does not invent a relationship; missing parents are shown as
  orphans, and a log with process auditing off says so instead of looking empty.
- **Triage at a glance** — summary strip, severity rails, and a `NOTABLE` badge
  driven by one embedded event-ID catalog (no second hardcoded list).
- **Timeline brush** — drag across the histogram to filter; the range survives
  paging and filter changes.
- **One search box** — `level:error event_id:4625 user:svc_backup "failed logon"`,
  plus `-term` negation and `/regex/`. See [docs/QUERY.md](docs/QUERY.md).
- **Pivots** — click any Event ID, source, channel, computer, user or IP in the
  detail panel to filter by it, or jump to a `±5m` / `±30m` window.
- **Logon sessions** — 4624/4634 paired by logon ID, with still-open sessions counted.
- **CSV export** of everything matching the current filters, not just the page.
- **Case export** — CSV or JSONL of the whole case (with `ts`, selected
  EventData and notebook fields) plus a portable `case.json` manifest that keeps
  pins, annotations and saved searches. Exports are written inside the case
  directory; evidence files are never copied.
- **MCP for Agents** — MCP server with bearer token, loopback-only,
  read-only tools, resources and prompts. See [docs/MCP.md](docs/MCP.md).
- **Native speed** — a 125 MB, 195k-event log parses in ~6 s and filters in
  ~0.14 s; queries are indexed walks, not full scans of raw XML.

---

## Requirements

- Linux
- Rust 1.88+ (<https://rustup.rs>)
- A modern browser

## Install

```bash
git clone https://github.com/andry968/evtx_workbench.git
cd evtx_workbench
chmod +x install.sh
./install.sh
```

`install.sh` runs the test suite, then builds `native/target/release/evtx-workbench`.

## Run

```bash
chmod +x run.sh
./run.sh                     # port 5001
EVTXWB_PORT=8080 ./run.sh    # another port
./run.sh doctor              # verify identity isolation from evtx_viewer
```

> Do not run with `sudo`. The app only reads the `.evtx` files you point it at and
> binds a local port. Environment variables are namespaced (`EVTXWB_ROOT`,
> `EVTXWB_PORT`, `EVTXWB_MCP`, `EVTXWB_MCP_TOKEN`, `EVTXWB_MCP_ALLOW_REMOTE`,
> `EVTXWB_EVIDENCE_ROOTS`, `EVTXWB_AUDIT_LOG`, `EVTXWB_MAX_CASES`,
> `EVTXWB_MAX_EVIDENCE`, `EVTXWB_MAX_FILE`, `EVTXWB_TOTAL_BYTES`) so the fast
> viewer cannot pick up this fork's settings by accident.

Open <http://localhost:5001>, name a case, and paste the path of an `.evtx` file
that already exists on this machine. Nothing is uploaded or copied: the case
stores the path and the file's SHA-256. The server prints a banner with the exact
URL to copy, so you do not have to guess the port.

Evidence paths must sit inside an allowed root: `$HOME` and the current
directory by default, or whatever `EVTXWB_EVIDENCE_ROOTS` (colon-separated) /
`evidence_roots` in `config.json` says.

---

## How you use it

1. **New case** — a name plus the path of an `.evtx` file; the server validates
   the path, hashes the file and starts parsing with chunk progress.
2. **Add evidence** — `+ Evidence` takes another path; each file becomes a tab
   and appears in the right-hand rail with its status, event count and hash.
3. **Read the summary** — totals, severity split, and the volume histogram.
4. **Narrow** — brush the timeline, type a query, or use the sidebar filters.
   With **All evidence** on, filters run across every evidence at once.
5. **Inspect** — click a row for EventData, the original XML, and pivot buttons.
6. **Read the findings** — the **Findings** view runs the shared rule engine on
   the active evidence, or on all of them with **All evidence**; clicking a card
   opens the record it cites.
7. **Follow the case flow** — **Case flow** joins records across evidence on a
   shared value inside a chosen window, names the value and gap, and calls each
   row a hypothesis. **Pin** keeps a link in `case.json`; the pin opens the
   target record and survives a reload.
8. **Check the process tree** — **Process tree** builds parenting from 4688/4689
   for the active evidence, flagging orphans and saying plainly when auditing
   was off.
9. **Write it down** — star the record, add a note and tags, save the search.
10. **Export** — one **Export** button opens a small overlay: CSV (with a
    selectable separator), JSONL, or the case manifest.
11. **Close case** — returns to Welcome; the case and its evidence stay on disk.

Shortcuts: `Alt+←/→` or `Alt+1…9` switch evidence, `Alt+A` toggles All evidence,
`←` / `→` move between pages, `G` or `Ctrl+G` jumps to a page. `Alt+Z` switches UTC/local
timestamps, `Alt+T` light/dark, `Alt+W` closes the case. Views: `Alt+E` events,
`Alt+F` findings, `Alt+G` case flow, `Alt+P` process tree, with `Alt+J` / `Alt+K`
moving through the finding cards.

---

## Performance

End to end through the HTTP API, on a 12-core machine:

| Log | Events | Parse | Filtered search | CSV export |
|---|---|---|---|---|
| 1.1 MB | 122 | ~0.02 s | ~0.002 s | ~0.001 s |
| 18.9 MB | 29,447 | ~0.9 s | ~0.03 s | ~0.04 s |
| 125.8 MB | 195,064 | ~5.8 s | ~0.14 s | ~0.23 s |

Parsing dominates. Free-text and `user=`/`ip=` filters read a precomputed
per-event haystack instead of rebuilding one per request: on a synthetic
195k-event bench a literal match over every row dropped from ~63 ms to ~26 ms,
and a `user=` filter from ~62 ms to ~8 ms. Reproduce it yourself:

```bash
cd native && cargo test --release --test filter_bench -- --ignored --nocapture
```

Details and the memory trade-off: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Agent access over MCP (Optional)

The viewer can expose the loaded sessions to a local agent — OpenCode, Claude
Code, Claude Desktop, OpenClaw, OpenAI Codex. It is **off by default**, bound to
loopback, and gated by a bearer token. One click on **MCP** in the toolbar turns
it on and shows ready-to-paste configs. The token survives restarts; after a
reload, use **Reveal** in the MCP panel to see it again. **Rotate & disconnect**
is only for a leaked token — it invalidates every connected agent.

```json
{
  "mcpServers": {
    "evtx-workbench": {
      "type": "http",
      "url": "http://127.0.0.1:5001/mcp",
      "headers": { "Authorization": "Bearer <token>" }
    }
  }
}
```

An agent gets 11 read-only tools (search, findings, neighbours, logon pairs and
per-user logons via `get_logons`, timeline and parse health via `get_summary`,
merged case timeline via `case_events`, `process_tree`, cross-evidence
`case_correlate`, …), session and case resources,
and five guided prompts. Everything taken from the log is sanitised and marked
`untrusted: true`, so it cannot pose as instructions.

Full reference, security model and client snippets: [docs/MCP.md](docs/MCP.md).

---

## Documentation

| Document | Contents |
|---|---|
| [docs/MCP.md](docs/MCP.md) | MCP server: setup, all tools/resources/prompts, findings rules, untrusted data, security model, client configs |
| [docs/QUERY.md](docs/QUERY.md) | Search syntax: filters, negation, regex, logic rules, examples, autocomplete |
| [docs/API.md](docs/API.md) | HTTP API: every endpoint, `/events` parameters, status and error shapes |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | How parsing, indexing and filtering work, project layout, benchmarks, limitations |
| [docs/CASE_FORMAT.md](docs/CASE_FORMAT.md) | `case.json` v1: fields, integrity states, quotas, what is not portable |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model: CSRF, path-only evidence, permissions, audit, prompt injection, residual risk |

---

## Notable event IDs and catalog

Labels and the `NOTABLE` badge come from one embedded catalog
(`native/data/event_ids.json`). It holds **priority** event IDs with channel,
provider, category, key fields, ATT&CK references and a short analyst note — not
a complete list of Windows IDs. `triage_priority` is a hint about reading order,
not a severity verdict; `baseline_level` keeps the level Windows recorded.

Entries cite Microsoft's public audit-event and event-log documentation
(paraphrased) plus MITRE ATT&CK technique IDs. ATT&CK is © The MITRE Corporation
and is used with attribution under its terms of use.

---

## Limitations worth knowing

- **Local use only.** The UI and REST endpoints have no authentication; only
  `/mcp` is token-gated. Bind to `127.0.0.1` (the default).
- **In-memory sessions.** Parsed events live in RAM and disappear on restart;
  the case keeps the paths and hashes, so reopening re-parses the originals.
- **Cases are local.** `case.json` stores canonical absolute paths, so a case is
  not portable to another machine (see [docs/CASE_FORMAT.md](docs/CASE_FORMAT.md)).
- **Deleting a case keeps the evidence.** Only the case directory is removed;
  the `.evtx` files at the referenced paths are never touched.
- **No MCP progress notifications** (rmcp 3.12 limitation); calls stay short instead.
- **Findings are a starting point, not a verdict.** The rule set only looks at
  the event IDs it names and says `rules_are_complete: false` in the payload; a
  quiet Findings view is not a clean bill of health.
- **Case flow is a join, not causation.** Links are labelled hypotheses: they
  say two records share a value inside a window, never that one caused the other.
- **The process tree needs 4688 auditing.** With process-creation auditing off,
  the view says so instead of drawing an empty tree, and nodes cap at 500.
- **Resume is a click, not automatic.** After a browser reload the Welcome screen
  offers *Resume last case*; nothing is parsed until you click it.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `cargo: command not found` | Install Rust (<https://rustup.rs>), re-run `./install.sh` |
| Linker errors while building | Install a C toolchain (`build-essential` on Debian/Ubuntu) |
| Port 5001 in use | `EVTXWB_PORT=8080 ./run.sh` |
| Case rejected | The path must be absolute, end in `.evtx`, and resolve inside an evidence root |
| Timeline is empty | The log has no parseable timestamps |
| Agent cannot connect | Check **MCP** is on, the token is current, and the client points at `127.0.0.1` (not a container name) |

No log to test with? See
[sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
or [mdecrevoisier/EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack).

---

## License

MIT License — see [LICENSE](LICENSE). Contributions and suggestions are welcome.
