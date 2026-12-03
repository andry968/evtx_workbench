> Arsip log implementasi M0–M5, dipindahkan dari PLAN.md pada 2026-12-01.
> Dokumen ini mencatat keputusan dan verifikasi yang sudah terjadi; rencana ke depan ada di PLAN.md.

# Rencana Pengembangan — DR EVTX Workbench (`evtx_workbench`)

> Diperbarui 2026-11-28 — **revisi alur path-only, Welcome, dan Alur Kasus**.
> Bahasa: Indonesia.
> **Status:** repo sudah dibuat dan M0 selesai serta sudah di-push. M1–M5 **selesai** (M4/M5 lihat §19–§20); tersisa commit/push manual oleh user.
> Dokumen ini menggantikan inventaris jalur Pro di `evtx_viewer/PLAN.md §3`; viewer cepat tidak diubah.
> `PLAN.md` diabaikan oleh `.gitignore` warisan upstream — agar tracked, pakai `git add -f PLAN.md`.

---

## 0. Prinsip & hierarki

1. **Plan sebelum fork.** Urutan sudah dijalankan: tag `v0.1.0` → fork → rename identitas → M0.
2. **Fokus repo ini hanya workbench.** Roadmap viewer cepat tetap di `evtx_viewer/PLAN.md`.
3. **Draft lama jangan dipakai.** `~/.opencode/plan/evtx-mcp-plan.md` sudah kedaluwarsa (stdio, installer, 13 tool, tanpa token).
4. **Path-only, tanpa upload.** Semua evidence berupa referensi ke file `.evtx` yang sudah ada di path. Tidak ada drag-drop/upload di workbench.
5. **Hapus case ≠ hapus bukti.** Delete case hanya menghapus manifest/cache/session; file di path asli tidak pernah disentuh.
6. **Korelasi adalah hipotesis, bukan pembuktian.** Setiap hubungan harus menyebut alasan dan data log tetap `untrusted`.
7. **Fix engine naik ke upstream dulu.** Parser, filter, query, sanitizer, findings evaluator, dan katalog event ID diperbaiki di `evtx_viewer`, lalu di-port/cherry-pick ke sini.
8. **Fitur case tidak pernah di-backport.** Manifest, evidence, annotation, korelasi, dan UI workspace hanya ada di repo ini.
9. **Satu evaluator untuk aturan.** UI Findings dan `find_findings` MCP memanggil fungsi yang sama; golden test jadi gerbang merge.
10. **History git tetap utuh** supaya cherry-pick dari `upstream` mungkin.
11. `evtx_viewer` tetap dipakai orang yang hanya ingin "lihat cepat"; workbench tidak memaksa migrasi.

---

## 1. Ringkasan

**DR EVTX Workbench** adalah workstation DFIR berbasis kasus untuk file `.evtx` di Linux: buka case dari path, kumpulkan beberapa bukti lintas host, aturan Findings yang transparan, process tree, alur kasus lintas evidence, dan agent lokal lewat MCP. "DR" adalah inisial/brand penulis; identifier teknis sengaja tidak memakai prefiks `dr-`.

| | Viewer cepat (`evtx_viewer`) | Workbench (`evtx_workbench`) |
|---|---|---|
| Sesi | satu file, RAM, hilang saat restart | banyak bukti per case, referensi path + hash, re-parse saat dibuka |
| Masuk data | upload file | **path `.evtx`**, tanpa upload |
| Model | upload → triage | Welcome → case → evidence → findings → alur → handoff |
| Identitas | `evtx_viewer`, port 5000, MCP key `evtx-viewer` | `evtx_workbench`, port 5001, MCP key `evtx-workbench` |
| MCP | 9 tool read-only | warisi 9 tool + resource case + `process_tree` + `case_correlate`, tetap read-only |
| Write path | tidak ada case write | REST saja, path-only, Origin/CSRF, allowlist |

Non-goal:

- Bukan upload/drag-drop. Tidak ada endpoint upload di workbench.
- Bukan case JSON portabel antar mesin. v1 **lokal saja** (path canonical); bundle export menyusul kalau dibutuhkan.
- Bukan rewrite UI ke React/Vue. Tetap satu `index.html` + JS/CSS terpisah agar mudah di-port dari upstream.
- Bukan LLM server. Tidak ada ringkasan AI di server; agent yang melakukan penalaran, server hanya memberi fakta bersih.
- Bukan backport fitur case ke `evtx_viewer`.
- Bukan layanan jaringan. Default bind `127.0.0.1`; token gate untuk semua endpoint bila host non-loopback.
- Bukan "detection product". Findings dan korelasi adalah aturan/heuristik transparan, bukan ML.

---

## 2. Baseline, repo, dan identitas

### 2.1 Baseline — selesai

- P0.7 di `evtx_viewer` sudah di-commit (`ca69ad1` — clear session) dan di-push; `main` bersih.
- Test viewer hijau: **96 passed**; tag **`v0.1.0`** dibuat di `cdb9b78` dan sudah di-push ke `origin`.
- Titik fork = `v0.1.0`, bukan `main` yang belum stabil.

### 2.2 Repo — selesai (M0)

GitHub tidak mengizinkan fork ke owner yang sama, dan sesi kerja tidak punya kredensial GitHub, jadi clone dilakukan dari path lokal tag, lalu remote diubah:

```bash
git clone --branch v0.1.0 <path-lokal>/evtx_viewer evtx_workbench
cd evtx_workbench
git switch -c main
git remote rename origin upstream
git remote set-url upstream https://github.com/andry968/evtx_viewer.git
git remote add origin https://github.com/andry968/evtx_workbench.git
git push -u origin main
```

Hasil akhir: `origin` → `andry968/evtx_workbench`, `upstream` → `andry968/evtx_viewer`. Remote `upstream` dipertahankan untuk `git fetch upstream` + cherry-pick. Commit pertama workbench: `ef161dc workbench: isolate fork identity from evtx_viewer` (sudah di-push).

### 2.3 Identifier — diterapkan di M0

| Item | Nilai | Status |
|---|---|---|
| Nama produk | DR EVTX Workbench | diterapkan |
| Repo | `andry968/evtx_workbench` | diterapkan |
| Binary / crate | `evtx-workbench` (v0.1.0) | diterapkan |
| Config dir | `~/.config/evtx_workbench/` (token + settings + daftar root evidence) | diterapkan; field root evidence M1 |
| Case dir | `~/.local/share/evtx_workbench/cases/` | konstanta sudah ada, dipakai M1 |
| Audit log | `~/.local/state/evtx_workbench/audit.jsonl` | M5 |
| Port default | `5001` (viewer cepat tetap 5000) | diterapkan |
| MCP client key / server name | `evtx-workbench` — **jangan** `evtx-viewer` | diterapkan |
| Env | `EVTXWB_ROOT`, `EVTXWB_PORT`, `EVTXWB_MCP`, `EVTXWB_MCP_TOKEN`, `EVTXWB_MCP_ALLOW_REMOTE` | diterapkan |
| Allowlist evidence | config `evidence_roots`, default `$HOME` + cwd; override `EVTXWB_EVIDENCE_ROOTS` | M1 |
| Skill OpenCode | `.opencode/skills/evtx-workbench/` | M4 |
| Judul README viewer (opsional) | "DR EVTX Viewer" — repo tetap `evtx_viewer` | keputusan terbuka §13 |

Subcommand `evtx-workbench doctor` (lewat `./run.sh doctor`) memverifikasi: config dir tidak sama dengan viewer, port tidak 5000, MCP key berbeda, permission case dir `0700`. Test identity mengunci konstanta agar tidak drift saat cherry-pick. Konstanta upload dir dari M0 **tidak dipakai** karena workbench path-only; boleh dihapus saat M1 bila tidak ada referensi lagi.

### 2.4 Layout

Struktur `v0.1.0` dipertahankan, modul baru ditambahkan bertahap (jangan extract `evtx-core` dulu — keputusan upstream-first):

```
evtx_workbench/
├── native/
│   ├── src/
│   │   ├── main.rs            # Axum, banner, doctor dispatch
│   │   ├── identity.rs        # SUDAH ADA: konstanta + doctor + test
│   │   ├── case.rs            # M1: manifest, CRUD, hash, kuota, allowlist
│   │   ├── evidence.rs        # M1: validasi path, canonicalize, hash, parse
│   │   ├── correlation.rs     # M3: korelasi lintas evidence
│   │   ├── annotation.rs      # M1/M2: star/note/tag/saved search
│   │   ├── proctree.rs        # M3: 4688/4689
│   │   └── parse.rs query.rs model.rs logon.rs csvout.rs config.rs mcp.rs findings.rs
│   ├── data/                  # event_ids.json, findings.json (dari upstream)
│   └── tests/
├── src/index.html + app.js + style.css  # single-page, modular
├── docs/{CASE_FORMAT,MCP,API,QUERY,ARCHITECTURE,SECURITY}.md
└── README.md + PLAN.md
```

---

## 3. Model case & penyimpanan

### 3.1 Layout di disk

```
~/.local/share/evtx_workbench/cases/<case-uuid>/
├── case.json                  # manifest versi 1, atomic write
└── meta.json                  # opsional: cache status parse, bukan source of truth
```

Tidak ada direktori `evidence/` berisi salinan file. Evidence adalah **referensi** ke path asli.

- UUID case stabil selama case ada. UUID evidence stabil per entri.
- `session_id` = UUID per evidence per case; `record_id` unik di dalam evidence. Setiap baris lintas evidence wajib membawa `session_id` + label evidence.
- Re-parse saat case dibuka; file di path asli tetap sumber kebenaran, cache hanya percepatan.
- Delete case: hapus direktori case + session; **jangan** menyentuh file yang direferensikan.

### 3.2 Skema `case.json` v1

```json
{
  "schema_version": 1,
  "case_id": "…uuid…",
  "title": "INC-2026-0142",
  "created_at": 1764300000,
  "updated_at": 1764301200,
  "timezone": "UTC",
  "evidence": [
    {
      "id": "…uuid…",
      "label": "DC01",
      "path": "/abs/canonical/path/Security.evtx",
      "original_name": "Security.evtx",
      "sha256": "…",
      "size": 131072000,
      "added_at": 1764300000,
      "parse": { "status": "ready", "events": 195064, "errors": 0 }
    }
  ],
  "annotations": [
    { "session_id": "…", "record_id": 4625, "starred": true,
      "tags": ["lateral-movement"], "note": "…" }
  ],
  "saved_searches": [
    { "name": "4625 burst", "filter": "event_id:4625 -user:svc_backup" }
  ],
  "pinned_links": [
    { "from": { "session_id": "…", "record_id": 1 },
      "to": { "session_id": "…", "record_id": 2 },
      "reason": "user=svc_backup sama, Δ=38s" }
  ],
  "ui_state": { "open_tabs": ["…uuid…"], "active_tab": "…uuid…" }
}
```

Aturan skema:

- `schema_version` wajib. Migrasi v1 → vN ditulis sebagai fungsi murni dengan test round-trip; versi tidak dikenal ditolak dengan pesan jelas.
- `path` adalah canonical absolut dan **lokal**. Case JSON tidak dijanjikan bisa dipindah ke mesin lain; bundle export bukan v1.
- `timezone` eksplisit (`UTC` atau `local` + nama zone). Timeline wajib melabeli zone.
- `case.json` dan `meta.json` ditulis atomik (temp + rename). Direktori `0700`, file `0600`.
- `annotations`, `saved_searches`, dan `pinned_links` ditulis analis, tetapi **case JSON yang diimpor dianggap untrusted** — sanitizer + escape saat render, tanpa eksekusi.
- Label evidence bisa diganti dari UI; perubahan masuk manifest, bukan mengubah path.

### 3.3 Integritas

- SHA-256 dihitung saat evidence ditambahkan dan **diverifikasi ulang setiap case dibuka serta tepat sebelum parse** (TOCTOU).
- Ketidaksesuaian → `TAMPER`, tampil di UI, audit log; jangan diperbaiki otomatis.
- File hilang atau tidak lagi readable → `MISSING`, bukan crash.
- Path di luar allowlist saat dibuka → `UNTRUSTED_PATH`, minta pengguna memperbaiki atau menghapus entri; jangan diamkan.

### 3.4 Kuota (default, bisa di-override env)

| Batas | Default | Env |
|---|---|---|
| Case aktif | 20 | `EVTXWB_MAX_CASES` |
| Evidence per case | 8 | `EVTXWB_MAX_EVIDENCE` |
| Ukuran satu file sebelum parse | 2 GB | `EVTXWB_MAX_FILE` |
| Total manifest/cache (bukan file bukti) | 20 GB | `EVTXWB_TOTAL_BYTES` |

Kebijakan: **tanpa LRU**. Saat penuh, penambahan case/evidence ditolak dengan alasan yang menyebut batas terlampaui. Tidak ada eviction diam-diam.

---

## 4. Welcome, workspace, dan Alur Kasus

### 4.1 Welcome & case manager

Layar pertama saat browser dibuka adalah **Welcome**: logo **DR EVTX Workbench** dan dua pilihan utama.

**New case**
1. Form: **nama case** + **satu path file `.evtx`**.
2. Validasi sebelum Create: path ada, bukan folder, ekstensi `.evtx`, `canonicalize()`, masuk allowlist root, ukuran ≤ cap, readable.
3. Ringkasan sebelum konfirmasi: nama, ukuran, hash singkat.
4. **Create** → tulis manifest → buka session → state **Parsing** dengan progress dari upstream.
5. Parsing gagal → tampilkan error + tombol retry/ganti path; jangan meninggalkan case setengah jadi tanpa status.

**Open case**
- Daftar case yang pernah dibuat: judul, id pendek, `updated_at`, jumlah evidence, status parse terakhir.
- Aksi per baris: **Open** (parse ulang evidence) atau **Delete**.
- **Delete** hanya lewat sini, dengan dialog konfirmasi yang menyebut nama case + jumlah evidence, dan teks eksplisit: *"File bukti di path asli tidak dihapus."*

Lainnya:
- Tombol opsional **Resume last case** (simpan `last_case_id` di config). Default **off** supaya membuka browser tidak memicu parse otomatis.
- Dari workspace hanya ada **Close case** → kembali ke Welcome; case tetap tersimpan.

### 4.2 Workspace

- Evidence sebagai tab; rightbar berisi daftar bukti per case dengan status parse, jumlah event, label host, dan hash singkat.
- **Open file = tambah bukti/tab** lewat path; **Close case** bukan hapus.
- Pencarian lintas evidence memakai `search_across_sessions`; setiap baris membawa `session_id` dan label. Timeline gabungan dan pivot user/IP lintas log.
- Tab **Findings**: severity + priority, aturan pemicu, ambang (`window`/`min_count`), record_id pembuktian; klik → evidence + event.
- **Process tree** dari 4688/4689: node = PID + process + user + evidence, edge = parent→child.
  - PID reuse: timestamp menolak parent yang mulai setelah child.
  - Orphan / `ParentProcessId` kosong → root dengan penjelasan.
  - Audit 4688 tidak aktif → status "process audit disabled", jangan mengarang tree.
- **Case notebook**: star, catatan, tag, saved search — semuanya masuk `case.json`, bertahan setelah refresh.
- Light theme sebagai toggle (default dark); keyboard nav untuk pindah tab, next/prev finding, close tab.
- Tetap single HTML; JS dipecah per modul (`case.js`, `findings.js`, `correlation.js`, `proctree.js`, `mcp-panel.js`).

### 4.3 Alur Kasus (korelasi v1)

Mengubah beberapa tab yang masing-masing punya cerita menjadi **satu cerita kasus**. Bukan AI: join berdasarkan kunci bersama.

- **Kunci default:** `user` (`TargetUserName`, `SubjectUserName`), `ip` (`IpAddress`), `host`/`computer`, `event_id`, `logon_id` (4624↔4634), `process`/PID + command line (4688).
- **Jendela waktu default:** ±5 menit; bisa diubah lewat `window_seconds`.
- **Output:** timeline rantai lintas evidence. Tiap baris memuat `from`/`to` (`session_id` + `record_id`), label evidence, **alasan hubungan** (mis. `user=svc_backup sama, Δ=38s`), dan `hypothesis: true`.
- **Contoh:** `DC01 4625 gagal dari 10.20.4.11` → `SRV01 4624 type 3, user sama, +38s` → `SRV01 4688 powershell -enc …` → `DC01 4720 akun dibuat`.
- **Interaksi:** klik baris → lompat ke tab + record aslinya; tombol **Pin ke laporan** menyimpan link ke `pinned_links` di manifest.
- **Batasan eksplisit:** ini kandidat hubungan, bukan sebab-akibat. Jangan tulis "A menyebabkan B". Nilai dari log tetap melewati sanitizer dan berlabel `untrusted`.
- **Graf node-edge penuh** ditunda; v1 cukup timeline + alasan + pin.

---

## 5. REST write path & lifecycle

Semua penulisan lewat REST, bukan MCP. Tiap endpoint write wajib: Origin/CSRF check, token gate bila host non-loopback, dan audit log. **Tidak ada endpoint upload.**

| Method | Path | Fungsi |
|---|---|---|
| `POST` | `/api/cases` | case baru dari `title` + `path` (satu evidence awal) |
| `GET` | `/api/cases` | daftar case + ringkasan untuk layar Open case |
| `GET` | `/api/cases/{id}` | manifest + status evidence |
| `PUT` | `/api/cases/{id}` | judul, timezone, ui_state, label evidence |
| `DELETE` | `/api/cases/{id}` | hapus manifest/cache/session; **file bukti tidak dihapus** |
| `POST` | `/api/cases/{id}/evidence` | tambah evidence dari `path` |
| `DELETE` | `/api/cases/{id}/evidence/{eid}` | hapus referensi + session; file asli utuh |
| `PUT` | `/api/cases/{id}/annotations` | star/note/tag |
| `PUT` | `/api/cases/{id}/saved-searches` | simpan query |
| `POST` | `/api/cases/{id}/correlate` | jalankan korelasi untuk UI |
| `POST` | `/api/cases/{id}/export` | case JSON / JSONL / CSV |
| `POST` | `/api/cases/import` | impor case JSON lokal (untrusted) |

Aturan evidence by path:

1. Root allowlist dari config (`evidence_roots`, default `$HOME` + cwd). Path di luar root ditolak dengan daftar root yang diizinkan.
2. `canonicalize()` dulu; symlink yang keluar root ditolak.
3. Cek ukuran sebelum parse; cap sesuai kuota.
4. Hash saat ditambahkan, diverifikasi ulang saat buka dan sebelum parse.
5. Session dibuat hanya setelah validasi + hash lolos.

Delete case memerlukan konfirmasi UI; server tetap menerapkan aturan "jangan hapus path yang direferensikan" sebagai pertahanan kedua. Session dibuang saat Close case, Delete case, atau Delete evidence.

---

## 6. MCP boundary

- Transport HTTP loopback + bearer token, key **`evtx-workbench`**, token file di `~/.config/evtx_workbench/config.json`. Token stabil saat restart; **Reveal** non-destruktif; **Rotate & disconnect** hanya untuk token bocor.
- Warisi 9 tool `v0.1.0` apa adanya: `list_sessions`, `get_summary`, `search_events`, `search_across_sessions`, `get_event`, `get_logons`, `lookup_event_ids`, `find_findings`, `neighbors`.
- Tambahan:
  - `process_tree(session_id)` — node/edge dengan batas node, `truncated`.
  - `case_correlate(case_id, keys?, window_seconds?, filters?)` — kandidat hubungan lintas evidence; tiap baris `hypothesis: true` + alasan + `record_id`.
  - Resource `evtx://cases`, `evtx://case/{id}/manifest`, `evtx://case/{id}/annotations`, `evtx://case/{id}/pinned-links`.
  - Prompt `investigate_case` (lintas evidence + korelasi), `build_report` (bukti + MITRE + rekomendasi).
- Semua tool tetap `readOnlyHint: true`. Tidak ada tool case management/MCP write pada rilis pertama. Opsi `--enable-case-tools` dengan `destructiveHint` menyusul (§13).
- Envelope seragam: `session_id`/`case_id`, `filters_applied`, `total`, `returned`, `truncated`, `elapsed_ms`. `structuredContent` + `outputSchema`, text block fallback.
- Sanitizer: ANSI, C0/C1, zero-width, bidi override, BOM, soft hyphen, Unicode tag block `U+E0000–U+E007F`; cap panjang; delimiter + label `untrusted_log_data`. `raw_xml` tidak dikirim kecuali diminta. Berlaku juga untuk annotation dan alasan korelasi.
- `initialize` membaca `clientInfo` → audit log; instructions menyebut resource case + skill workbench. Tanpa klaim auto-discovery.
- Limit server-side tetap: 200 rows/call, 100 findings, 40 neighbours, 20 000 char XML, ~120 bucket, batas node/edge korelasi.

---

## 7. Findings engine & parity

- Salin `native/data/findings.json` + `native/src/findings.rs` dari `v0.1.0` (12 rule, JSON, `priority = low|medium|high|critical`, `window_seconds: 0` = satu finding per grup, burst memakai jendela terpadat).
- Perluas rule: `rdp_from_public_ip`, `encoded_command`, `account_created_then_privileged_group`, `audit_tamper`, dll. Setiap rule memuat `mitre`, `rationale`, ambang eksplisit.
- Satu evaluator dipakai UI dan `find_findings`; override (`rule_ids`, `min_priority`, `window_seconds`, `min_count`) identik dengan upstream.
- Output: `rules_version`, `rules_are_complete: false`, daftar id, window/group values, sampai 20 record_id pembuktian.
- **Golden test wajib**: untuk fixture sama, findings UI == `data.findings` dari `find_findings`. Gagal = tidak boleh merge.

---

## 8. Export

- CSV: 9 kolom lama + `ts` + EventData pilihan (`user`, `ip`, `LogonType`, `ProcessName`, `CommandLine`) + opsi XML/catatan.
- JSONL: satu event per baris, field lengkap.
- Case JSON: round-trip penuh (manifest + annotation + saved search + pinned links). **Lokal saja**; path canonical tidak dijamin cocok di mesin lain.
- Export ditulis ke allowlist dir, tidak pernah ke context agent. UI menampilkan path hasil, bukan isi file.
- Bundle export (menyalin file evidence) bukan v1; dicatat sebagai keputusan terbuka §13.

---

## 9. Keamanan & observability

1. Origin/CSRF pada semua write; token gate bila bind bukan loopback.
2. Path-only: allowlist root + `canonicalize()` + symlink guard + size cap sebelum parse; verifikasi ulang sebelum parse (TOCTOU).
3. Tidak ada `shell`/`eval`; tidak ada panggilan LLM dari server; tidak ada endpoint upload.
4. Delete case/evidence tidak boleh menghapus file di path yang direferensikan — ditegakkan server, bukan hanya UI.
5. Prompt injection: sanitizer default-on untuk log, annotation, dan alasan korelasi.
6. Atomic write, `0700`/`0600`; status `TAMPER`, `MISSING`, `UNTRUSTED_PATH` ditampilkan, tidak disembunyikan.
7. Audit log: endpoint, case_id, evidence_id, path, jumlah event, durasi, hasil (termasuk delete, TAMPER, kuota ditolak).
8. Stdout hygiene: log ke stderr; banner warna hanya saat TTY.
9. `evtx-workbench doctor` memeriksa isolasi identitas (§2.3).

---

## 10. Milestone & acceptance

| Milestone | Isi | Acceptance | Status |
|---|---|---|---|
| **M0 — Fork & identitas** (0,5 hari) | Tag `v0.1.0`, repo, remote `upstream`, rename binary/config/port/MCP key, `doctor` | Binary jalan di 5001; tidak bentrok; MCP key beda; test hijau | **Selesai** — `ef161dc`, di-push; 98 test hijau |
| **M1 — Case core path-only** (2–3 hari) | Skema v1, CRUD case REST, validasi + hash + allowlist, re-parse, kuota, Close vs Delete | Create dari path sukses; hash diubah → `TAMPER`; path luar root ditolak; delete manifest tidak menghapus file bukti; kuota penuh ditolak jelas | **Selesai** — lihat §16 |
| **M2a — Welcome & case manager** (1–2 hari) | Logo + Welcome, form New case, daftar Open case, Delete dengan konfirmasi, state Parsing, Close case | Alur Welcome → Create → Parsing → workspace lolos di browser; Delete konfirmasi dan file evidence tetap ada | **Selesai** — lihat §17 |
| **M2b — Workspace** (2–3 hari) | Tab evidence, rightbar, lintas-search, timeline gabungan, notebook, light theme, keyboard nav, timezone | Refresh tidak hilang konteks; pivot user/IP lintas 4 evidence; timestamp berlabel UTC/lokal | **Selesai** — lihat §17 |
| **M3 — Findings, tree & Alur Kasus** (3–4 hari) | Rule JSON baru, Findings UI, process tree, korelasi timeline + alasan + pin | Output UI == `find_findings`; tree benar pada PID reuse/orphan; korelasi chain 3 evidence tampil dengan alasan dan klik lompat ke record; label hipotesis | **Selesai** — lihat §18 |
| **M4 — MCP & export** (1–2 hari) | `process_tree`, `case_correlate`, resource case, prompt, CSV/JSONL/case JSON, sanitizer, skill | Agent menyelesaikan investigasi lintas evidence tanpa dump raw; export memuat pinned links + EventData + ts | **Selesai** — lihat §19 |
| **M5 — Hardening & rilis** (1 hari) | CSRF, permission, audit, CI, docs, tag rilis | `doctor` hijau; negatif test lolos; artifact linux-x64 | **Selesai (kode + CI)** — lihat §20; tag/push menunggu user |

Urutan: **M1 → M2a → M2b → M3 → M4 → M5**. Setiap milestone di-commit terpisah; push dilakukan manual oleh user.

---

## 11. Testing

- **Fixture**: subset `sbousseaden/EVTX-ATTACK-SAMPLES`, set multi-host sintetis 4 file, file korup, file > cap, symlink keluar root, file dengan hash diubah, file path hilang, trace 4688 dengan PID reuse, chain korelasi 3 evidence dengan ground truth.
- **Unit**: migrasi `schema_version`, validasi path, allowlist/symlink, hash verify + TOCTOU, kuota, evaluator rule, process tree edge case, korelasi (kunci + window), sanitizer, Origin/CSRF.
- **Parity**: golden JSON viewer vs workbench untuk parser/filter/findings; hasil `find_findings` == Findings UI.
- **Protokol MCP**: inspector, `tools/list`, `resources/list`, `prompts/list`, `structuredContent`, error `-32002`, budget output, `case_correlate`.
- **Negatif**: path traversal, path absolut di case JSON impor, versi tidak dikenal, session hilang, file > 2 GB, token salah, Origin asing, delete case yang salah menimpa file bukti.
- **E2E**: Welcome → New case → Parsing → workspace; Open case; Delete dengan konfirmasi + file bukti tetap ada; Add evidence by path; chain korelasi 3 tab → pin → export case.
- Alur CTF 3 potongan tetap dijalankan ulang di `v0.1.0` sebelum fork (sudah lolos).

---

## 12. Risiko & mitigasi

| Risiko | Mitigasi |
|---|---|
| Fork dari `main` belum ditag | checklist §2.1; tag `v0.1.0` dibuat + di-push — **sudah** |
| Drift config/port/MCP key saat cherry-pick | tabel §2.3 + `doctor` + test identity — **sudah** |
| Path user berubah/hilang setelah case dibuka | `TAMPER`/`MISSING`, re-hash sebelum parse, status di manifest |
| Path di luar allowlist | `UNTRUSTED_PATH` + pesan berisi root yang diizinkan |
| Delete case salah hapus bukti | server tidak pernah menghapus path referensi; test negatif khusus |
| Dua evaluator findings | golden test parity sebagai gerbang merge |
| Korelasi dianggap pembuktian | label `hypothesis: true` + alasan + copy eksplisit di UI |
| `case.json` impor jadi vektor injeksi | untrusted, sanitizer + escape, versi ketat |
| Single HTML membengkak | modul JS per domain, tinjau di M2b/M4 |
| Windows/macOS build | ditunda (§13), rilis pertama linux-x64 |

---

## 13. Keputusan terbuka (rekomendasi)

1. **Tag rilis pertama workbench**: `v0.1.0` di repo sendiri. Rekomendasi: pakai itu.
2. **Format rule**: JSON (sudah dipakai upstream). Rekomendasi: jangan perkenalkan YAML dependency.
3. **Windows binary**: tunda sampai M5 selesai.
4. **Tool MCP manajemen case**: tidak ada di rilis pertama; nanti di balik `--enable-case-tools` dengan `destructiveHint`.
5. **Case JSON portabel / bundle export**: **diputuskan lokal saja untuk v1**; bundle menyusul jika ada kebutuhan handoff resmi.
6. **Resume last case**: default off; bisa diaktifkan sebagai opsi tanpa mengubah alur Welcome.
7. **Allowlist root default**: `$HOME` + cwd, override lewat config/`EVTXWB_EVIDENCE_ROOTS` — rekomendasi, perlu konfirmasi saat M1.
8. **Kunci + window korelasi v1**: user/IP/host/event id/logon id/process, ±5 menit — rekomendasi, bisa diset per permintaan.
9. **Soft branding viewer cepat**: judul README "DR EVTX Viewer" opsional; repo tetap `evtx_viewer`.

---

## 14. Deliverable

Sudah terkirim di M0:

- Repo `andry968/evtx_workbench` dengan history dari `v0.1.0` dan remote `upstream`.
- Binary `evtx-workbench` (HTTP :5001) + `doctor` + test identitas.

Menunggu M1–M5:

- Case model v1 path-only + Welcome & case manager + workspace multi-evidence.
- Findings UI + process tree + **Alur Kasus (korelasi v1)**.
- 9 tool MCP warisan + `process_tree` + `case_correlate`, resource case, prompt investigasi; tetap read-only.
- Export CSV/JSONL/case JSON dengan pinned links.
- Docs: `docs/CASE_FORMAT.md`, `docs/SECURITY.md`, pembaruan docs existing, skill workbench.
- Golden test, fixture kecil, CI linux-x64, tag rilis workbench.

---

## 15. Riwayat

| Tanggal | Commit | Catatan |
|---|---|---|
| 2026-11-28 | `cdb9b78` (upstream) | Tag `v0.1.0` viewer; baseline fork |
| 2026-11-28 | `ef161dc` | M0 — isolasi identitas workbench, doctor, test, docs |
| 2026-11-28 | — | Revisi PLAN: path-only tanpa upload, Welcome & case manager, Alur Kasus v1 (belum di-commit) |
| 2026-11-30 | — | M2a + M2b: Welcome/case manager, tab evidence, lintas-search, timeline gabungan, notebook, light theme, timezone, keyboard (§17) |
| 2026-11-30 | — | M3: rule engine ops + 4 rule baru, Findings UI, process tree 4688/4689, korelasi lintas evidence + pin, label hipotesis (§18) |

---

## 16. M1 — catatan implementasi

**Selesai:** case core path-only.

Modul baru: `native/src/case.rs` (skema v1, `CaseStore`, kuota), `native/src/evidence.rs`
(allowlist, validasi, SHA-256, re-verifikasi), `native/src/annotation.rs` (star/tag/note).
`identity::UPLOAD_DIR` dihapus karena workbench tidak punya upload; `config.rs` menambah
`evidence_roots`; `model::Session` menyimpan `case_id` dan label di balik lock agar rename
sampai ke sesi hidup.

REST (lihat `docs/API.md`, format di `docs/CASE_FORMAT.md`):
`POST/GET /api/cases`, `GET/PUT/DELETE /api/cases/{id}`, `POST /api/cases/{id}/open|close`,
`POST /api/cases/{id}/evidence`, `DELETE /api/cases/{id}/evidence/{eid}`,
`PUT /api/cases/{id}/annotations`, `PUT|DELETE /api/cases/{id}/saved-searches`.
`/upload` **dihapus**; UI sekarang meminta nama case + path.

Keputusan yang diambil saat implementasi:

1. **`session_id` = `evidence.id`.** Satu id dipakai manifest, REST dan MCP, jadi setiap
   baris lintas evidence bisa dilacak balik ke entri manifest. Tidak ada pemetaan kedua.
2. **Hash dicek dua kali.** Saat `open` dan sekali lagi tepat sebelum parser membuka file
   (`spawn_case_parse`). Status hasilnya (`tampered`/`missing`/`untrusted_path`) ditulis ke
   manifest; sesi lama untuk entri yang gagal dibuang, bukan disajikan ulang.
3. **`meta.json` belum dipakai.** Status parse disimpan di `case.json` supaya tidak ada dua
   sumber kebenaran yang bisa berselisih. Cache parse menyusul bila memang perlu.
4. **Kuota tanpa LRU**, sesuai §3.4: penolakan menyebut batas dan nama env.
5. **Create atomik secara logis.** Bila evidence pertama gagal ditempel setelah manifest
   dibuat, case dihapus lagi sehingga tidak ada case setengah jadi.
6. **Rename label menembus sesi.** `PUT /api/cases/{id}` memperbarui `Session::label` yang
   hidup, agar `list_sessions` MCP tidak menampilkan label lama sampai case dibuka ulang.
7. **Case root dipaksa `0700`** saat start (`ensure_layout`), jadi `doctor` melaporkan apa
   yang benar-benar ditegakkan server, bukan sisa umask dari build lama.
8. **Nama `FAILED` doctor diperbaiki** — sebelumnya berbunyi "identity collides" untuk
   kegagalan permission case dir.

Test: **135 hijau** (`cargo test --offline`), `clippy -D warnings` bersih. Cakupan M1:
round-trip skema + migrasi versi ditolak, normalisasi/sanitasi manifest, CRUD store,
kuota case/evidence, hash berubah → `TAMPER`, path luar root + symlink keluar root
ditolak, delete case menyisakan file bukti, delete evidence menyisakan file + membersihkan
annotation, Origin asing ditolak, tidak ada endpoint `/upload`.

Belum dikerjakan (di luar M1): Welcome/case manager penuh, tab evidence, Findings UI,
korelasi, export case JSON, import case JSON, audit log.

### 16.1 Checklist M1

- [x] `case.json` skema v1, `schema_version` wajib, versi asing ditolak (§3.2)
- [x] Tulis atomik (temp + rename), dir `0700`, file `0600` (§3.2)
- [x] `path` canonical absolut, lokal, tanpa salinan file (§3.2)
- [x] `timezone` eksplisit, default `UTC` (§3.2)
- [x] Label evidence bisa diganti dari UI → masuk manifest, path tidak berubah (§3.2)
- [x] Sanitasi + batas panjang untuk `annotations` / `saved_searches` (§3.2)
- [x] SHA-256 saat tambah evidence (§3.3)
- [x] Verifikasi ulang saat case dibuka (§3.3)
- [x] Verifikasi ulang tepat sebelum parse / TOCTOU (§3.3)
- [x] `TAMPER` terlihat, tidak diperbaiki otomatis (§3.3)
- [x] `MISSING` bukan crash (§3.3)
- [x] `UNTRUSTED_PATH` + daftar root yang diizinkan (§3.3)
- [x] Kuota case 20 / evidence 8 / file 2 GB / total 20 GB via env (§3.4)
- [x] Tanpa LRU: penolakan menyebut batas + nama env (§3.4)
- [x] Validasi sebelum Create: ada, bukan folder, `.evtx`, `canonicalize()`, allowlist, size, readable (§5)
- [x] Allowlist dari config `evidence_roots`, default `$HOME` + cwd (§5)
- [x] Tidak ada endpoint upload (§0.4, §5)
- [x] Create case dari path (§10)
- [x] CRUD case REST + `open` / `close` (§10)
- [x] Delete case **tidak** menghapus file bukti — ditegakkan server, bukan UI (§10)
- [x] Origin/CSRF pada semua endpoint write case (§5)
- [x] `session_id` = `evidence.id`, bisa dilacak ke manifest (§3.1)
- [x] Test: 135 hijau, `clippy -D warnings` bersih (§11)
- [x] Docs: `docs/CASE_FORMAT.md`, `API.md`, `ARCHITECTURE.md`, `README.md`, `MCP.md`
- [ ] `meta.json` / cache parse — sengaja ditunda, status di `case.json` (§3.2)
- [ ] Audit log — milik M5 (§10)
- [ ] Bundle/export case JSON — bukan v1 (§3.2)

Sisa M1: **tidak ada**. Dua item tidak dicentang adalah keputusan cakupan, bukan utang
yang tertinggal di M1.


---

## 17. M2 — catatan implementasi

**Selesai:** M2a (Welcome & case manager) dan M2b (Workspace multi-evidence).

### 17.1 Yang dibangun

| Lapisan | Isi |
|---|---|
| REST | `GET /api/cases/{id}/events` — baris gabungan dari seluruh evidence yang siap, tiap baris membawa `session_id` + `label`; filter/paging/sort sama dengan `/events`; `sessions[]` melaporkan jumlah match per evidence. `GET /api/cases/{id}/overview` — total, `level_counts`, satu `timeline` gabungan (±120 bucket), `sessions[]`. Keduanya GET read-only dan tetap `200` saat evidence belum siap. |
| Welcome | Logo + dua panel: **New case** (nama + satu path) dan **Open case** (judul, id pendek, jumlah evidence, label, `updated_at`, status parse, tombol Open/Delete). Tombol **Resume last case** muncul bila `localStorage` menunjuk case yang masih ada. |
| Workspace | Bar tab evidence (dot status, label, jumlah event/%), `+ Evidence`, toggle **All evidence**, rail kanan (status, event, hash 12 karakter, path), notebook (star/note/tag + saved search), tombol timezone, theme, **Close case**. |
| Notebook | Strip di detail panel: ☆/★, note, tag; disimpan lewat `PUT /annotations`. Saved search disimpan/dihapus lewat `PUT|DELETE /saved-searches`. Baris yang di-star diberi tanda ★ di tabel. |
| Tampilan | Light theme lewat override variabel CSS + `localStorage`; timestamp bisa UTC atau lokal (label kolom ikut berubah); timeline gabungan dan tabel ikut format zona yang dipilih. |
| Keyboard | `Alt+←/→` dan `Alt+1…9` pindah evidence, `Alt+A` All evidence, `Alt+Z` zona waktu, `Alt+T` theme, `Alt+W` Close case, `Alt+S` star. |

File yang disentuh: `index.html` (struktur Welcome + workspace), `src/app.js`
(modul case/evidence/notebook/theme di atas mesin tabel yang sudah ada),
`src/style.css` (Welcome, tab, rail, note strip, light theme),
`native/src/main.rs` (dua handler + test), `docs/API.md`, `README.md`, `PLAN.md`.

### 17.2 Keputusan yang diambil

1. **Resume tetap satu klik.** PLAN §4.1 meminta auto-resume default off, jadi
   refresh browser mendarat di Welcome dengan tombol **Resume last case** —
   konteks tidak hilang, tetapi parse tidak jalan tanpa persetujuan.
2. **Satu endpoint gabungan, bukan N request.** All-evidence memakai
   `/api/cases/{id}/events`; UI tidak menggabungkan halaman per tab (itu akan
   salah saat paging/sort). Timeline gabungan dihitung dari event, bukan dengan
   menjumlahkan bucket per file yang bisa berbeda lebar.
3. **Tab = evidence.** `session_id` tetap sama dengan `evidence.id` (keputusan
   M1), jadi tab, rail, annotation, dan `pinned_links` nanti memakai id yang sama.
4. **Klik baris gabungan tidak memindah tab.** Detail diambil dari evidence
   pemilik baris dan panel menampilkan label evidence; analis tidak kehilangan
   hasil pencarian lintas evidence hanya untuk membaca satu record.
5. **Timezone hanya label.** Tidak ada penulisan ulang fakta log: `ts` tetap
   epoch, `time` dari parser tetap UTC; UI memformat ulang saat zona diganti.
6. **Status non-siap ditampilkan, bukan disembunyikan.** Evidence `tampered`,
   `missing`, `untrusted_path`, atau `error` tampil sebagai pill merah dan panel
   kosong berisi alasannya; polling berhenti saat semua evidence tidak lagi
   `parsing`/`pending`.
7. **Theme dan tinggi detail panel tetap di `localStorage`.** Tidak masuk
   `case.json` supaya manifest tetap berisi data kasus, bukan preferensi UI.
8. **Findings/process tree/korelasi tidak dikerjakan di M2.** Tombol/keyboard
   next-prev finding sengaja belum ada; itu M3.

### 17.3 Checklist M2

- [x] Welcome sebagai layar pertama, logo + nama produk (§4.1)
- [x] Form **New case**: nama + satu path, validasi sebelum Create, error menyebut root yang diizinkan (§4.1)
- [x] Daftar **Open case**: judul, id pendek, `updated_at`, jumlah evidence, status parse (§4.1)
- [x] **Delete** lewat dialog konfirmasi yang menyebut nama + jumlah evidence dan file asli tidak dihapus (§4.1)
- [x] State **Parsing** dengan progress per evidence; gagal → pesan + status, bukan case setengah jadi (§4.1)
- [x] **Close case** kembali ke Welcome, case tetap tersimpan (§4.1)
- [x] Resume last case (satu klik, default off) — konteks refresh tidak hilang (§4.1, §13.6)
- [x] Tab evidence + status + jumlah event; `+ Evidence` lewat path (§4.2)
- [x] Rail kanan: daftar evidence, status, jumlah event, label, hash singkat, path (§4.2)
- [x] Lintas-search: satu filter untuk semua evidence, tiap baris membawa `session_id` + label (§4.2)
- [x] Timeline gabungan lintas evidence + brush tetap bekerja (§4.2)
- [x] Notebook: star, note, tag, saved search — bertahan setelah refresh karena masuk `case.json` (§4.2)
- [x] Light theme sebagai toggle, default dark (§4.2)
- [x] Keyboard nav: pindah tab, All evidence, theme, timezone, close case (§4.2)
- [x] Timezone eksplisit: UTC/lokal, label kolom dan timeline ikut (§4.2, §3.2)
- [x] `Alt+S` star record yang sedang dibuka (§4.2)
- [x] Server: merged events + merged overview, tetap read-only (§4.2, §5)
- [x] Test baru: gabungan dua evidence berurutan waktu, overview = total level, kasus tanpa evidence siap tetap `200` (§11)
- [x] `cargo test`: **137 hijau**; `clippy --all-targets -D warnings` bersih (§11)
- [x] Smoke test HTTP nyata: create → add evidence → overview → merged events → annotation → saved search → close → open → delete; file bukti tetap ada
- [x] Alur klik penuh di browser: Welcome → Create → Parsing → workspace → add evidence → All evidence → star/note/tag → saved search → light theme → timezone lokal → `Alt+2` → Close case → Resume terlihat → dialog Delete; **0 error konsol**, file bukti tetap ada setelah delete (headless Chrome via CDP)
- [x] Bug yang ditemukan uji browser dan diperbaiki: label *Allowed roots* kosong di Welcome (sekarang `GET /api/cases` mengembalikan `allowed_roots`), dan menyimpan search kosong memunculkan `alert()` yang memblokir UI (diganti status inline)
- [x] Pivot user/IP lintas evidence: filter berjalan di All evidence dan baris gabungan membawa `session_id` + label; diuji di browser dengan 2 evidence (bukan 4)
- [x] Docs: `docs/API.md` (dua endpoint baru), `README.md` (status M2, alur pakai, shortcut, batasan)

Sisa M2: **tidak ada kode**; yang tersisa hanya verifikasi visual/klik di browser
dan bukti pivot 4 evidence. Keduanya masuk daftar uji E2E §11 dan bisa dijalankan
sebelum M3 dimulai.

---

## 18. M3 — catatan implementasi

**Selesai:** Findings, process tree, dan Alur Kasus (korelasi + pin).

### 18.1 Yang dibangun

**Engine**

- `native/src/findings.rs`: condition ops baru `equals`, `contains`, `ip_public`
  (plus `Condition.value` opsional), helper `is_public_ip`, dan 2 unit test.
- `native/data/findings.json` → `rules_version: "2026-11.1"`; 4 rule baru:
  `rdp_logon_from_public_ip`, `rdp_failure_from_public_ip`, `encoded_command`,
  `audit_tamper`.
- `native/src/proctree.rs`: `build(&[Event]) -> ProcessTree` dari 4688/4689,
  node/edge, `parent_status` (`root`/`attached`/`orphan`) + `parent_note`,
  exit 4689 dipasangkan ke node yang mulai lebih dulu, MAX_NODES 500.
  Log tanpa 4688 → `available: false` + catatan bahwa auditing mungkin mati.
- `native/src/correlation.rs`: `Record::from_event`, `correlate(records, window,
  keys)`, key default `user/ip/computer/logon_id/process`, window 1…86400,
  hanya lintas evidence, nearest partner per record, cap 200, tiap link
  `hypothesis: true`.
- `case.rs`: `upsert_pinned_link` (session harus ada, `record_id` > 0, reason
  disanitasi + di-clip, dedupe pasangan from/to, kuota) dan
  `remove_pinned_link(index)`.

**HTTP (read-only kecuali pin)**

- `GET /findings/{id}` — keluaran evaluator bersama, **identik** dengan
  `find_findings` MCP.
- `GET /api/cases/{id}/findings` — findings semua evidence siap, diberi
  `session_id` + `label`, urut prioritas lalu count, cap 100.
- `GET /process_tree/{id}`.
- `POST /api/cases/{id}/correlate` — body `window_seconds`, `keys`, `session_ids`
  opsional.
- `PUT /api/cases/{id}/pinned-links`, `DELETE /api/cases/{id}/pinned-links/{index}`
  — keduanya lewat aturan `Origin` yang sama dengan write case lain.

**UI**

- Switch view: **Events / Findings / Case flow / Process tree** (`Alt+E/F/G/P`).
- Findings: kartu prioritas + ATT&CK + alasan + jumlah record; klik kartu →
  `jumpToRecord(session_id, record_id)` membuka record di view Events.
  `Alt+J`/`Alt+K` pindah antar kartu.
- Case flow: pilih window (±1m…±1d), baris menyebut nilai yang sama, Δ, label
  evidence dan EID; klik baris → record tujuan; **Pin** menyimpan ke manifest,
  daftar pin bisa dihapus dan bertahan setelah reload.
- Process tree: indentasi, `orphan` ditandai + alasannya; log tanpa 4688
  menampilkan penjelasan, bukan pohon kosong.
- Sidebar filter + toolbar disembunyikan di view non-Events supaya panel dapat
  lebar penuh; dikembalikan lewat `applyVolumeVisibility()`/`syncRangeBar()` agar
  brush timeline tidak rusak.

### 18.2 Keputusan yang diambil

1. **Tidak ada rule stateful.** Urutan `account_created_then_privileged_group`
   butuh state antar-event; itu tidak muat di format rule data. Ditambahkan 4
   rule baru yang tetap deklaratif dan deviasi ini dicatat di sini.
2. **Findings UI memakai evaluator yang sama, bukan salinan.** Test paritas
   membandingkan JSON endpoint dengan `findings::evaluate` langsung.
3. **Korelasi adalah join, bukan inferensi.** Hanya lintas evidence, nearest
   partner, dan `hypothesis: true` ada di payload agar klien tidak bisa
   menampilkannya sebagai sebab-akibat.
4. **PID reuse diselesaikan dengan waktu.** Parent harus mulai lebih awal;
   kalau tidak, node jadi `orphan` dengan catatan, bukan edge palsu.
5. **Auditing mati ≠ tidak ada proses.** `available: false` + `note` eksplisit.
6. **Pin divalidasi terhadap manifest.** Session di luar case → `404`, pasangan
   sama mengganti reason (bukan duplikat), reason kosong → `pinned by analyst`.
7. **Tree/korelasi/findings tidak menulis ke case** kecuali pin; tetap read-only
   sesuai §0.

### 18.3 Checklist M3

- [x] Rule JSON baru + ops `equals`/`contains`/`ip_public`; `rules_version` naik (§7)
- [x] `GET /findings/{id}` identik dengan `find_findings` MCP (test paritas) (§7)
- [x] `GET /api/cases/{id}/findings` menjumlah semua evidence siap + label; total == jumlah per evidence (§7)
- [x] Process tree 4688/4689: parent lebih tua, PID reuse → orphan, missing parent → orphan + alasan, tanpa 4688 → `available:false` (§8)
- [x] Korelasi lintas evidence: window, key default, nearest partner, cap 200, `hypothesis:true`; same-evidence tidak pernah dilink (§8)
- [x] Pin: PUT/DELETE, validasi session, dedupe pasangan, bertahan setelah reload, `Origin` asing → 403 (§8)
- [x] UI empat view + keyboard `Alt+E/F/G/P`, `Alt+J/K`; klik kartu/baris → record di view Events (§9)
- [x] Label hipotesis terlihat di UI (banner Case flow + `hypothesis` di payload) (§9)
- [x] `cargo test --offline`: **151 hijau, 1 ignored** (sebelumnya 137); `clippy --all-targets -D warnings` bersih; `node --check src/app.js` OK (§11)
- [x] Uji browser CDP: Findings (1 kartu, scope per evidence & All evidence, keyboard), klik kartu → record 1102 terbuka, Case flow 14 link dengan `Δ0s` dan label dua evidence, Pin → `1 pinned`, bertahan setelah reload, hapus pin → 0, klik baris → record 4625 terbuka, Process tree → `Unavailable` + alasan 4688, kembali ke Events utuh; **0 error konsol**
- [x] Bug yang ditemukan uji browser dan diperbaiki: sidebar filter + toolbar melayang menutupi view baru → disembunyikan di view non-Events
- [x] Docs: `docs/API.md` (5 endpoint M3 + semantik hipotesis/pin), `README.md` (status M3, highlights, alur, shortcut, batasan)

### 18.4 Batasan pengujian M3 (jujur)

- **Tidak ada fixture 4688** di repo, jadi view Process tree hanya teruji pada
  jalur "auditing off" di browser. Logika pohon (attach, PID reuse, orphan)
  diuji dengan 4 unit test sintetis; belum ada bukti visual pohon berisi.
- **Fixture tidak berbagi nilai identitas**, jadi korelasi pada tiga fixture asli
  menghasilkan 0 link. Jalur UI-nya diuji dengan menambahkan salinan fixture yang
  sama sebagai evidence kedua (14 link `user=IEUser`), lalu salinan dihapus.
  Ini menguji join + pin, bukan cerita lintas host yang realistis.
- Belum ada ekspor yang menyertakan pinned links; itu bagian M4.

---

## 19. M4 — catatan implementasi

### 19.1 Yang dibangun

- **MCP case context.** `EvtxMcp` sekarang menerima `Arc<CaseStore>`; `Envelope`
  punya `case_id` opsional. Tool count naik 9 → 11, prompt 3 → 5.
- **`process_tree`** (`session_id`): membungkus `proctree::build`, envelope
  `total/returned/truncated`; `available:false` + `note` saat tidak ada 4688.
- **`case_correlate`** (`case_id`, optional `keys`, `window_seconds`,
  `session_ids`, `filters`): memuat manifest, memakai sesi live per evidence,
  melewati record tanpa `ts`, menjalankan `correlation::correlate` yang sama
  dengan HTTP, dan mengembalikan status/kontribusi setiap evidence. Semua link
  `hypothesis:true`, cap 200.
- **Resource case:** `evtx://cases`, `evtx://case/{id}/manifest`,
  `evtx://case/{id}/annotations`, `evtx://case/{id}/pinned-links`. Case yang
  tidak ada → `-32002`; id bukan UUID → `-32602`; URI asing → `-32002`.
- **Prompt:** `investigate_case` (manifest → findings per evidence → korelasi →
  tree → notebook/pin) dan `build_report` (verifikasi ulang record, ATT&CK dari
  rule, caveat).
- **Export module** (`native/src/export.rs`):
  - CSV 23 kolom: 9 kolom lama + `ts` + `user`, `ip`, `logon_type`,
    `process_name`, `command_line` + `starred`, `tags`, `note` + `raw_xml`,
    `raw_xml_error`.
  - JSONL satu objek per event, `data` urut dokumen, annotation opsional.
  - `case_json` = manifest penuh (evidence/hash/parse, annotations, saved
    searches, pinned links).
  - `POST /api/cases/{id}/export` menulis ke
    `cases/<id>/exports/` (dir `0700`, file `0600`, atomic rename) dan
    mengembalikan path + bytes + jumlah event. Nama file dibuat server; format
    asing → `400`; tidak pernah menyalin evidence.
- **CSV per sesi** (`/export/{id}`) memakai renderer yang sama, jadi kolomnya
  identik dan annotation case ikut bila record sudah di-star.
- **CSRF hardening tambahan:** `Sec-Fetch-Site: cross-site|same-site` ditolak
  walaupun `Origin` tidak dikirim.
- **Audit** (`native/src/audit.rs`): JSONL append-only, `0600`, parent `0700`,
  `EVTXWB_AUDIT_LOG` untuk override. Mencatat case create/update/open/close/
  delete/import, evidence add/remove/verify (termasuk TAMPER), annotation, saved
  search, pin, export, dan lifecycle MCP enable/disable/rotate/reveal. Tidak ada
  teks log yang disalin.
- **UI:** rail Export dengan tombol Case CSV / Case JSONL / Case manifest;
  status menampilkan path hasil, bukan isi file.

### 19.2 Checklist M4

- [x] `process_tree` MCP + envelope + `available:false` note
- [x] `case_correlate` MCP lintas evidence + `filters` + status per evidence
- [x] Resource `evtx://cases` + 3 template case
- [x] Prompt `investigate_case` + `build_report`; `PROMPT_COUNT=5`
- [x] CSV 23 kolom dengan `ts` + EventData pilihan + pin/annotation
- [x] JSONL + `case_json` round-trip annotations/saved searches/pins
- [x] Export ditulis di case dir, path-only, `0700/0600`, atomic
- [x] UI export case + status path
- [x] Docs: `docs/API.md` (endpoint + format), `docs/MCP.md` (11 tools,
  6 template, 5 prompt, 16 rule), `docs/CASE_FORMAT.md` (`exports/`),
  `README.md`, skill `.opencode/skills/evtx-workbench/SKILL.md`
- [x] Test baru: 2 export endpoint (CSV annotations/pins, JSONL + format
  invalid), 1 audit integration, 1 export→delete→import round-trip; total
  **159 hijau, 1 ignored**
- [x] Bukti live HTTP: create → add evidence → merged events 22 → export
  CSV/JSONL/case_json (`pins 1`, `annotations 1`) → bad format 400 → delete
  mempertahankan evidence
- [x] Bukti live MCP: initialize, `tools/list` 11 (semua `readOnlyHint`),
  `resources/list`, 6 template, 5 prompt; semua 11 tool dipanggil;
  `case_correlate` 93–97 link pada dua salinan fixture; 4 resource case dibaca;
  tanpa token 401, token salah 401, Origin asing 403
- [x] Bukti browser CDP: open case → 18 baris → Findings control → klik Export
  Case CSV → file 36 event, header `session_id,label,event_id,…,ts,…`,
  **0 error konsol**

### 19.3 Batasan M4 (jujur)

- Tetap **tidak ada fixture 4688**, jadi `process_tree` berisi hanya diuji lewat
  4 unit test sintetis; live smoke menguji jalur `available:false`.
- Korelasi live memakai dua salinan fixture yang sama (93–97 link), bukan cerita
  lintas host nyata; join + window + pin sudah terbukti, realismenya belum.
- `include_xml:true` pada export besar belum diuji beban; setiap record dibaca
  ulang dari chunk aslinya.

---

## 20. M5 — catatan implementasi

### 20.1 Yang dibangun

- **Audit** lengkap dan ter-wire (lihat §19.1); test memastikan file `0600`,
  tidak memuat teks note/log, dan `export.case` mencatat case id + event count.
- **CSRF:** semua write (case, evidence, annotation, saved search, pin, export,
  import, MCP control) memakai `write_denied()` = Origin check + Sec-Fetch-Site.
- **Permissions/atomic:** case root `0700`, manifest/export/audit `0600`, tulis
  via temp + rename.
- **CI** `.github/workflows/ci.yml`: fmt check, clippy `-D warnings`, test,
  `node --check`, `./run.sh doctor`, release build, artifact
  `evtx-workbench-linux-x64` + SHA-256.
- **Docs:** `docs/SECURITY.md` (model, CSRF, path-only, import, prompt
  injection, token, audit, non-goals/residual risk), update README/API/MCP/
  CASE_FORMAT, skill OpenCode.
- **Formatting:** `cargo fmt --all` diterapkan ke seluruh crate agar CI fmt
  gate hijau.

### 20.2 Checklist M5

- [x] Audit log append-only + test permission/isi
- [x] Audit untuk TAMPER (evidence.verify), kuota/penolakan (result `rejected`),
  delete, export, MCP lifecycle
- [x] CSRF Origin + Sec-Fetch-Site pada semua write (test negatif live 403)
- [x] `docs/SECURITY.md`
- [x] CI linux-x64 + artifact + checksum
- [x] `cargo fmt --check`, clippy `-D warnings`, `cargo test`, `node --check`
- [x] `./run.sh doctor` hijau: binary/config/case dir/port 5001/MCP key
  `evtx-workbench`, case dir `0700`
- [x] Release build `native/target/release/evtx-workbench`
- [ ] **Tag rilis + push** — menunggu user (§10: push manual)

### 20.3 Verifikasi akhir (2026-11-30)

```
cargo test --offline       159 passed, 0 failed, 1 ignored
cargo clippy --all-targets -D warnings   clean
cargo fmt --all -- --check               clean
node --check src/app.js                   OK
cargo build --release --offline           OK (~3m50s)
./run.sh doctor                           OK
```

Live smoke (release binary, port 5197, HOME/XDG terisolasi):

- HTTP: 201 create, 18+4 event parse, merged 22, findings 0, correlate 200,
  annotation/pin 200, export CSV 22/JSONL 22/case_json 22 (pins 1,
  annotations 1), bad format 400, process tree `available:false`,
  delete `evidence_files_deleted: 0`, evidence masih ada, audit 10 baris.
- MCP: initialize + initialized, 11 tool (all read-only), 3 resource + 6
  template, 5 prompt; panggilan semua tool; `case_correlate` 93 link window
  default, 97 window 86 400 s; resource case terbaca; error path `-32602` /
  `-32002` benar; 401/401/403 untuk token/Origin.
- Browser (Chrome headless CDP): welcome memuat daftar case, open case → 18
  baris, klik Export Case CSV → file 12 525 byte / 36 event dengan header `ts`,
  0 console error.

### 20.4 Sisa pekerjaan user

1. Review diff dan commit per milestone (M4, M5) — PLAN tidak di-track
   (`.gitignore`), jadi keputusan commit PLAN ada di user.
2. Push ke `origin` dan buat tag rilis workbench (mis. `v0.1.1-workbench`).
3. Jalankan CI di GitHub; artifact linux-x64 akan diunggah.

---

## 21. F0 — fondasi pengukuran (2026-12-03)

F0 dikerjakan lebih dulu karena generator, korpus, dan baseline token adalah
dasar gate F1/F2/F3/F4 (PLAN v3.3 §4).

**Perubahan kode**

- `case.rs`: `dir_bytes` rekursif (manifest + `exports/` + `.cache/`), cek
  `used + ukuran_baru` saat `add_evidence` (pertumbuhan manifest) dan
  `write_export` (ukuran file). Tidak ada eviction.
- `export.rs`: netralisasi formula CSV (`= + - @ TAB CR` → prefiks `'`) hanya
  pada CSV; JSONL tidak diubah. Test positif/negatif ditambahkan.
- `native/src/bin/fixture_gen.rs`: generator EVTX besar yang memverifikasi
  dirinya sendiri. Satu chunk disalin utuh (offset BinXML tetap valid), id dan
  `TimeCreated` per record ditulis ulang (header record saja **tidak** mengubah
  XML), kedua CRC32 dihitung ulang. Opsi offset waktu dan patch nama komputer
  (UTF-16, panjang sama) untuk set multi-host.
- `native/src/bin/bench.rs`: parse, first page, filter per kelas, sort, export,
  korelasi, RSS/PSS per event, mode `--inspect` dan `--findings`.
- `native/src/bin/cache_spike.rs`: prototipe format D2 (`index-v1.bin`) dengan
  header SHA-256/parser/settings, CRC32 per blok, payload mmap, fallback saat
  rusak. Belum terhubung ke server.
- `scripts/check.sh`, `scripts/bench.sh`, `scripts/corpus.sh`,
  `scripts/mcp_baseline.py`. `docs/ARCHITECTURE.md` dikoreksi (findings sudah
  tampil di UI) dan bagian kuota diperbarui.
- Dependensi baru (D4): `crc32fast = "1"` dan `memmap2 = "0.9"`, keduanya hanya
  dipakai prototipe cache; `tools/list` tidak berubah.

**Hasil**

- Fixture: 100 MB/161 499 event, 500 MB/807 899, 1 GB/1 615 899, 1 GB ber-4688
  223 986; semuanya 0 parse error.
- Baseline 1 GB (page cache hangat): parse 34,6 s, PSS 1 594 B/event, free text
  103 ms, regex 315 ms (sudah di atas target gate F1 200 ms — target, bukan
  klaim). Run pertama 45,2 s masih page-cache-cold; run berulang 100 MB/500 MB
  stabil dalam 8–9%.
- Cache spike: PSS 674 vs 1 593 B/event (−57,7%), warm 9,68 s vs cold 40,8 s
  (4,22×), cache rusak → `columns CRC mismatch` dan fallback. **Keputusan:
  lanjut** dengan cache + accessor D3 di F1; margin warm hanya 0,32 s.
- Token: definisi 10 693 (target F2 ≤13 901), transkrip 8 skenario 31 631,
  `triage` 3 858 (target F2 ≤1 929).
- Korpus: 16 sample GPL-3.0 (14/16 rule punya sampel positif), 3 host sintetis
  (+60/+120 s), 3 file negatif; rincian dan celah ada di `docs/CORPUS.md`.
- Verifikasi: `scripts/check.sh` (fmt, clippy `-D warnings`, seluruh test) dan
  `docs/BENCHMARKS.md`/`docs/GATES.md` terisi.
