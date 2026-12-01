# PLAN — DR EVTX Workbench: Optimasi, Inovasi, dan Arah Produk

> Versi 2.0 · 2026-12-01 · Bahasa: Indonesia
> Status: rencana ke depan. Catatan implementasi M0–M5 ada di
> [`docs/IMPLEMENTATION_LOG.md`](docs/IMPLEMENTATION_LOG.md).
> `PLAN.md` di-ignore `.gitignore` warisan upstream; agar ikut ter-track:
> `git add -f PLAN.md`.
> Sasaran: workbench DFIR lokal yang lebih cepat dipakai, lebih jujur, dan
> lebih ramah agent daripada Event Viewer maupun SIEM untuk kasus file `.evtx`.

---

## 0. Ringkasan eksekutif

Hari ini workbench sudah punya hal yang tidak dimiliki Event Viewer: kasus
multi-evidence berbasis path, integritas SHA-256, notebook, findings yang
transparan, korelasi lintas file dengan label hipotesis, 11 tool MCP read-only,
dan audit log. Yang belum ada adalah **skala, kedalaman korelasi, detection
pack, laporan, dan bukti performa yang terukur**.

Rencana ini menolak dua arah yang menggoda: menyalin SIEM (ingestion, alerting
24/7, multi-tenant) atau berhenti sebagai viewer yang lebih rapi. Arah yang
diambil: **workbench agent-native dengan korelasi yang bisa dijelaskan dan
output kasus yang bisa diserahkan**.

Tiga taruhan:

1. **MCP sebagai antarmuka utama**, bukan pelengkap — hemat token, deterministik,
   dapat diaudit, dan cukup untuk menyelesaikan investigasi tanpa dump log.
2. **Korelasi yang bisa dijelaskan** — graf entitas + rantai + aturan sekuens,
   setiap edge menunjuk dua record dan satu nilai bersama. Tidak ada kotak hitam.
3. **Output kasus** — laporan sekali klik dengan hash bukti, rantai yang di-pin,
   findings ber-ATT&CK, dan pernyataan custody.

Enam fase, total ±19 orang-minggu untuk satu developer (bisa diparalelkan jadi
±13–14 minggu). Setiap fase punya gerbang angka, bukan sekadar daftar fitur.

---

## 1. Baseline hari ini

| Area | Kondisi | Bukti / catatan |
|---|---|---|
| Parse | per file, chunk sekuensial di `spawn_blocking` | 125 MB / 195k event ≈ 6 s (README); belum ada cache, mmap, atau cancel |
| Memori | seluruh `Event` di RAM per sesi | belum ada plafon per kasus |
| Query | 9 filter + free text (negasi, `/regex/`), sort 2 kolom | `query.rs`; p95 belum diukur |
| Korelasi | 5 kunci, nearest partner, window 1–86 400 s, cap 200, lintas evidence | `correlation.rs`; tanpa rantai, skor, normalisasi, atau urutan |
| Findings | 16 rule deklaratif, satu evaluator (UI = MCP) | `findings.json` v2026-11.1; tanpa Sigma, suppression, atau triage |
| MCP | 11 tool read-only, 9 resource, 5 prompt, bearer token loopback | tanpa cursor, projection, agregasi, atau write |
| Case | manifest v1, hash, audit JSONL, export CSV/JSONL/case_json | tanpa schema v2, laporan, atau custody bundle |
| UI | satu halaman, tabel non-virtual | 100k baris belum diuji |
| Platform | Linux | Windows/macOS belum |

---

## 2. Peta kompetitif

| Kapabilitas | Event Viewer | SIEM (Splunk/Elastic/Sentinel) | CLI (Chainsaw/Hayabusa) | Workbench kini | Target |
|---|---|---|---|---|---|
| Buka `.evtx` langsung | ya | tidak (ingest dulu) | ya | ya | ya |
| Pesan event terbaca | ya | ya | ya | ya (dari XML) | ya |
| Query terstruktur | XPath | SPL/KQL/EQL | filter CLI | 9 field + regex | + subset XPath, builder |
| Lintas host | via WEF | ya | multi-file | ya (satu kasus) | + entity graph |
| Detection-as-code | tidak | ya (Sigma/SPL) | Sigma | 16 rule bawaan | Sigma import + pack |
| Alert & triage | tidak | ya | tidak | findings saja | antrean + status triage |
| Laporan kasus | tidak | ya (dashboard) | tidak | export data | laporan MD/HTML |
| Integritas bukti | tidak | tidak | hash manual | SHA-256 + audit | + custody chain |
| Agent/MCP | tidak | plugin | tidak | 11 tool | MCP v2 + write opsional |
| Biaya operasional | rendah | tinggi | rendah | rendah | tetap rendah |

**Menang di:** nol ingestion, nol upload, provenance sampai `record_id`,
hipotesis eksplisit, agent-native, satu binary.
**Kalah di (dan tidak akan dikejar):** ingestion real-time, retensi terpusat,
RBAC multi-user, alerting 24/7, marketplace aplikasi.

---

## 3. Prinsip & non-goal

1. **Path-only.** Tidak ada upload; bukti tidak pernah disalin atau diubah.
2. **Hipotesis bukan kesimpulan.** Setiap link/rantai membawa `hypothesis: true`
   dan alasan yang menunjuk record.
3. **Satu evaluator.** UI, MCP, laporan, dan export memakai mesin rule yang sama.
4. **Read-only secara default.** MCP hanya menulis (annotation, pin, triage) di
   balik opt-in, scope token, dan audit.
5. **Angka dulu, fitur kemudian.** Setiap fase dimulai dari pengukuran dan
   diakhiri dengan gerbang regresi.
6. **Jujur soal batas.** Fitur yang tidak didukung dilaporkan, bukan diabaikan
   diam-diam (mis. Sigma yang tidak bisa dipetakan).
7. **Tidak membangun:** LLM di server, ingestion pipeline, database eksternal,
   multi-tenant, cloud sync, agent yang berjalan sendiri.

---

## 4. F0 — Fondasi pengukuran (1 minggu)

**Tujuan:** semua klaim performa punya angka yang bisa diulang.

Lingkup:

- `native/benches/` (criterion): parse dingin/panas, filter per field, sort,
  agregasi, timeline, korelasi 10k–1M record, export.
- `scripts/bench.sh`: unduh/siapkan fixture besar di luar repo, jalankan bench,
  tulis hasil ke `docs/BENCHMARKS.md`.
- Metrik HTTP (`hyperfine`): open case, page pertama, p95 query, export.
- Corpus uji: EVTX-ATTACK-SAMPLES, fixture 4688 (belum ada), set multi-host
  sintetis, kasus negatif untuk uji false positive.
- Anggaran di CI: test tetap wajib; bench nightly dengan toleransi regresi 10%.

Acceptance: tabel baseline di `docs/BENCHMARKS.md` terisi untuk 100 MB, 500 MB,
1 GB; satu perintah menghasilkan ulang angka yang sama ±5%.

---

## 5. F1 — Performa & skala (3 minggu)

**Tujuan:** 1 GB nyaman dibuka, 1 juta event tetap responsif, memori terbatas.

Lingkup:

1. **Index cache per evidence** (`.cache/index-v1.bin`) di direktori kasus:
   key = SHA-256 + versi index; berisi kolom yang di-query (level, event_id,
   source, computer, channel, user, ip, ts) dan offset record. Cache bisa
   dibuang kapan saja dan dibangun ulang; bukan sumber kebenaran.
2. **Parse lebih cepat**: mmap (`memmap2`), chunk paralel dengan batas core,
   merge terurut; progress per chunk tetap.
3. **Pembatalan & resume**: token `AtomicBool`, tombol Cancel, parse ulang
   melanjutkan dari chunk terakhir yang selesai (bila cache valid).
4. **Plafon memori**: anggaran per kasus (default 2 GB), eviksi cache halaman,
   pesan jelas saat anggaran terlampaui.
5. **Query planner sederhana**: pilih index yang paling selektif lebih dulu,
   batas waktu regex (mis. 2 s) dengan error yang jelas.
6. **Streaming export**: tulis per batch, bukan merakit seluruh string.
7. **UI tabel virtual**: render jendela baris, bukan 100k DOM node; kolom
   dinamis (EventData pilihan) tanpa full re-render.

Target: 1 GB dingin ≤ 60 s, hangat ≤ 10 s; page pertama ≤ 2 s; query p95
≤ 120 ms pada 1 juta event; RSS ≤ 1.5× ukuran file; scroll 100k baris ≥ 55 fps.

Acceptance: bench F0 menunjukkan target tercapai; tidak ada regresi >10% pada
kasus 100 MB; cache rusak/hilang tidak pernah menggagalkan open (fallback parse).

---

## 6. F2 — MCP v2 (3 minggu)

**Tujuan:** agent bisa menyelesaikan triage kasus dengan token sedikit dan hasil
yang bisa diaudit manusia.

### 6.1 Protokol & ergonomi

- **Cursor pagination** menggantikan `page`: `cursor` opaque, `next_cursor`,
  `total`, `returned`, `truncated` di semua tool daftar.
- **Field projection**: `fields=[...]` pada pencarian; default ringkas
  (`record_id, ts, event_id, level, user, ip, message≤120`).
- **Batch**: `get_events(refs[])` maksimal 50 record sekali panggil.
- **Provenance**: `_meta.case_id`, `filters_applied`, `rules_version`,
  `index_version`, `elapsed_ms` di setiap respons.
- **Error model stabil**: kode tetap + `next_action` (mis. "narrow the window").
- **Notifikasi** `tools/list_changed` saat case dibuka/ditutup (opsional klien).

### 6.2 Tool baru

| Tool | Guna | Catatan |
|---|---|---|
| `aggregate` | group-by + top-N satu field (user, ip, eid, host) | jawaban murah, bukan 200 baris |
| `timeline` | bucket waktu + filter | untuk pola burst/jeda |
| `gaps` | jeda aktivitas per entitas/host | deteksi dormansi |
| `compare_evidence` | ringkasan per evidence + delta | host drift |
| `entity_profile` | profil user/host/ip: sesi, findings, event kunci | pintu masuk investigasi |
| `chain` | jalur terbatas antar record/entitas lintas evidence | memakai F3 |
| `hunt` | jalankan saved search/library per kasus | konsistensi query |
| `get_report` | laporan kasus terstruktur (JSON) | memakai F5 |

### 6.3 Write opsional (opt-in)

- Flag `--enable-case-tools` + token scope `read` / `write`.
- Tool: `annotate_record`, `pin_link`, `set_triage`, `save_search`.
- Wajib: `idempotency_key`, audit per panggilan, `destructiveHint: false`,
  rate limit per menit, dan tidak ada tool delete.
- Default tetap read-only; UI menampilkan scope token yang aktif.

### 6.4 Keamanan & evaluasi

- Token per agent (beberapa token, masing-masing scope) + rotasi terpisah.
- Prompt injection: teks log tetap `untrusted_log_data`, tidak pernah menjadi
  instruksi; tool description tidak memuat data kasus.
- **Eval harness**: 10 tugas agent (triage, lateral movement, persistence,
  timeline gap, laporan) dengan kriteria lulus objektif + hitung token dan
  jumlah panggilan; dijalankan di CI malam.

Target: median token `triage_session` ≤ 4k (turun ≥50% dari sekarang); p95 tool
≤ 250 ms; 0 respons tanpa `total`/`truncated`; semua write tercatat di audit.

Acceptance: evaluasi lulus 8/10 tugas; semua tool punya `outputSchema`; tidak ada
tool yang bisa mengembalikan >200 baris tanpa cursor.

---

## 7. F3 — Korelasi 2.0 (4 minggu)

**Tujuan:** dari join berpasangan menjadi cerita lintas host yang bisa ditelusuri.

### 7.1 Model entitas

- Entitas: `user`, `host`, `ip`, `process` (path + hash bila ada), `logon_id`
  (scoped host), `service`/`task` bila tersedia.
- Normalisasi: case-insensitive, `DOMAIN\user` vs UPN, IPv4-mapped IPv6,
  trailing dot, path Windows case-insensitive, SID bila ada.
- `entities.rs` menghasilkan entitas + edge per event; disimpan sebagai index
  dalam memori, dibangun sekali per kasus, incremental saat evidence ditambah.

### 7.2 Graf & rantai

- `graph.rs`: adjacency per entitas, dibatasi window dan filter.
- `chain(start, direction, depth≤4, breadth≤8, window)` → jalur dengan skor:
  bobot per jenis edge (logon_id 1.2, process 1.5, user 1.0, ip publik 1.3),
  dedupe, dan **penjelasan per edge** (dua `record_id`, nilai bersama, Δt).
- Batas keras: node/edge, waktu, dan `truncated`, agar akun sibuk tidak menjadi
  dinding.
- UI: lane per host di timeline + panel rantai; klik edge → dua record asli.

### 7.3 Aturan sekuens

- Format deklaratif: state, predikat (event_id/field), `max_gap`, `group_by`,
  `must_not_see`, `min_count`.
- Contoh: 4625×5 → 4624 sukses → 4688 `powershell -enc` dalam 10 menit.
- Evaluator yang sama untuk UI, MCP, dan laporan.

### 7.4 Integritas waktu

- Deteksi clock skew per evidence dari anchor bersama (mis. logon id) atau
  offset manual; tampilkan `adjusted` dan jangan menulis ulang fakta (`ts` asli
  tetap ada). Urutan tampilan memakai waktu terkoreksi dengan label.

Target: bangun graf 200k record ≤ 5 s; query rantai ≤ 300 ms; 100% edge punya
provenance; 0 link tanpa nilai bersama.

Acceptance: fixture 3 evidence dengan ground truth menghasilkan rantai yang
diharapkan tanpa edge palsu; uji negatif (akun sibuk, PID reuse, jam miring)
lulus; semua label tetap `hypothesis`.

---

## 8. F4 — Detection pack & Sigma (3 minggu)

**Tujuan:** detection-as-code lokal, tanpa SIEM.

- **Import Sigma** (`sigma.rs`): YAML → IR internal → evaluator yang sama.
  Logsource Security/System/Sysmon; mapping field eksplisit
  (`EventID`, `TargetUserName`, `Image`, `CommandLine`, …).
- **Coverage report**: rule yang dipetakan, yang dilewati, dan alasannya
  (agregasi, `|base64`, `|cidr` parsial, field tidak ada). Tidak ada skip diam.
- **Rule pack** bawaan (di `native/data/rules/`): identity (4625/4740/4771),
  lateral movement (4624 type 3/10, 7045, 4697), persistence (4698, 4720+4732),
  defense evasion (1102, 104, 4688 encoded), ransomware precursor (shadow copy,
  bcdedit, defender tamper).
- **Kualitas rule**: suppression/allowlist dengan masa berlaku, catatan false
  positive per rule, status triage alert (`new/confirmed/benign`) di manifest v2.
- **Evaluasi**: corpus berlabel; laporkan recall dan FP, bukan hanya jumlah hit.
- **ATT&CK coverage map** per kasus.

Target: ≥60% rule SigmaHQ subset Windows terpetakan; recall ≥0.8 pada corpus
berlabel; setiap hit menyebut rule + versi + record; FP terukur dan terlihat.

Acceptance: golden test UI == MCP == laporan; rule pack dapat dimatikan per
kasus; import rule pengguna tidak bisa mengeksekusi kode.

---

## 9. F5 — UX setara/lebih dari Event Viewer (3 minggu)

- **Tabel**: virtual scroll, resize/reorder kolom, kolom EventData pilihan,
  multi-sort, multi-select + copy baris/kolom, density.
- **Query**: builder filter (field/op/value) yang menghasilkan sintaks yang sama,
  riwayat query, library saved search lintas kasus, subset XPath untuk
  import/export view (`*[System[(EventID=4624)]]`).
- **Detail**: XML tree (bukan blok teks), copy field, diff dua event, panel
  "apa arti Event ID ini" dari katalog.
- **Navigasi**: command palette dengan tombol yang tidak bentrok, `?` untuk
  bantuan shortcut, fokus cepat ke query/Event ID/Source.
- **Visual**: lane host di timeline, zoom process tree, sorotan korelasi.
- **Laporan**: `report.rs` menghasilkan Markdown + HTML mandiri (CSS print):
  metadata kasus, tabel bukti + SHA-256, findings ber-ATT&CK, rantai yang di-pin,
  notebook, gap, metodologi, caveat, pernyataan custody. Deterministik, semua
  teks log di-escape.

Target: 100k baris tetap ≥55 fps; laporan 100 findings ≤ 2 s; tidak ada regresi
aksesibilitas (fokus keyboard, aria pada dialog).

---

## 10. F6 — Rilis & kepercayaan (2 minggu)

- **Windows/macOS**: path drive letter + case-insensitive, config dir per OS,
  CI matrix, catatan WSL. Tanpa code signing di rilis pertama.
- **Supply chain**: `cargo-deny`, `cargo-audit`, SBOM CycloneDX di artefak rilis.
- **Audit tamper-evident**: hash chain (`prev_hash`) di `audit.jsonl`; verifikasi
  perintah `evtx-workbench audit verify`.
- **Custody bundle**: export `manifest.json` + laporan + CSV terfilter + hash
  bukti; opsional tanda tangan Ed25519 dengan kunci di config.
- **Docs**: `docs/BENCHMARKS.md`, `DETECTIONS.md`, `REPORT_FORMAT.md`,
  `WINDOWS.md`, pembaruan API/MCP/CASE_FORMAT (schema v2).
- **Rilis**: tag, changelog, artifact linux-x64 + windows-x64 + macOS.

---

## 11. Arsitektur target

Modul baru di `native/src/`: `index_cache.rs`, `entities.rs`, `graph.rs`,
`sequences.rs`, `sigma.rs`, `report.rs`, `cursor.rs`; `mcp.rs` dipecah menjadi
`mcp/tools/` agar tiap tool punya test sendiri. UI dipecah menjadi ES module
tanpa bundler (`src/js/table.js`, `timeline.js`, `findings.js`, `report.js`),
dengan route statis terbatas di server.

**Schema kasus v2.** Migrasi v1→v2 adalah fungsi murni dengan round-trip test;
naik versi bersifat satu arah, build lama menolak v2 dengan pesan jelas, dan
server menulis `case.v1.bak` sebelum menaikkan versi.

```json
{
  "schema_version": 2,
  "alerts": [
    { "rule_id": "failed_logon_burst", "rule_version": "2026-12.1",
      "first_seen": 0, "last_seen": 0, "record_refs": [], "triage": "new" }
  ],
  "rule_overrides": [{ "rule_id": "…", "enabled": true, "window_seconds": 300 }],
  "timeline_adjustments": [{ "session_id": "…", "offset_seconds": 0 }],
  "entities": { "normalization_version": 1 }
}
```

Aturan: cache/index bukan sumber kebenaran; semua turunan bisa dibangun ulang
dari evidence + manifest.

---

## 12. Metrik & gerbang kualitas

| Metrik | Baseline | Target | Diukur |
|---|---|---|---|
| Parse 1 GB (dingin / hangat) | belum | ≤60 s / ≤10 s | F0 bench |
| Page pertama 1 GB | belum | ≤2 s | hyperfine |
| Query p95 (1M event) | belum | ≤120 ms | F0 bench |
| RSS puncak | belum | ≤1.5× file | bench |
| Token `triage_session` | belum | ≤4k median | eval MCP |
| Tool p95 | belum | ≤250 ms | eval MCP |
| Graf 200k record | — | ≤5 s | F3 bench |
| Rantai (depth 4) | — | ≤300 ms | F3 bench |
| Recall findings (corpus) | belum | ≥0.8 | F4 eval |
| FP rate | belum | terukur & turun | F4 eval |
| Laporan 100 findings | — | ≤2 s | F5 test |

Definisi selesai tiap fase: test hijau, `fmt`/`clippy` bersih, bench tercatat,
docs diperbarui, tidak ada regresi >10%, dan demo 5 menit di browser.

---

## 13. Quick wins (≤1 hari, bisa dikerjakan kapan saja)

| Item | Nilai |
|---|---|
| Riwayat query + library saved search | kerja berulang hilang |
| Multi-select + copy baris/kolom | alur analis nyata |
| XML tree di detail | Event Viewer terasa kuno |
| Laporan Markdown v1 (tanpa PDF) | output kasus langsung |
| `aggregate` + cursor di MCP | memotong token drastis |
| Skor + alasan lebih kaya di korelasi | sinyal vs noise |
| Kolom EventData pilihan | triage tanpa buka detail |
| Tombol "explain this event id" | onboarding |
| Lane per host di timeline | cerita lintas host |
| `?` bantuan shortcut | discoverability |

---

## 14. Urutan & dependensi

| Minggu | Fase | Ketergantungan |
|---|---|---|
| 1 | F0 | — |
| 2–4 | F1 | F0 |
| 5–7 | F2 (MCP v2) | F1 untuk p95; `aggregate` bisa mulai lebih awal |
| 7–10 | F3 (Korelasi) | F1 untuk graf besar; UI lane dari F5 bisa menyusul |
| 11–13 | F4 (Sigma) | F3 untuk rule sekuens |
| 12–14 | F5 (UX + laporan) | F1 tabel virtual |
| 15–16 | F6 (rilis) | semua |

Paralelisasi: F2 dan F3 bisa berjalan bersamaan setelah F1; quick wins diambil
saat menunggu bench.

---

## 15. Risiko & mitigasi

| Risiko | Mitigasi |
|---|---|
| Scope creep ke SIEM | non-goal §3 + gerbang fase; tidak ada ingestion/alerting |
| Rule banyak, presisi rendah | corpus berlabel, ukur FP, suppression berbatas waktu |
| Sigma tidak sepenuhnya terpetakan | coverage report eksplisit; jangan klaim kompatibilitas penuh |
| MCP membanjiri konteks | budget, projection, `aggregate`, eval token |
| Cache/index korup | hash + versi, selalu bisa dibangun ulang, fallback parse |
| Memori besar | plafon per kasus, eviksi, pesan jelas |
| Korelasi dianggap bukti | `hypothesis`, provenance per edge, copy UI |
| Write tool disalahgunakan | opt-in, scope token, audit, idempotency, tanpa delete |
| Windows path/CI | matrix lebih awal di F6, uji path drive letter |
| Satu HTML membengkak | ES module per domain tanpa bundler |

---

## 16. Keputusan terbuka

1. Format cache index: biner kustom vs `postcard` (hindari dependensi baru bila
   memungkinkan). Rekomendasi: biner kecil berversi.
2. Parser YAML Sigma: `saphyr`/`yaml-rust2` (serde_yaml tidak dirawat).
   Rekomendasi: `saphyr` + test korpus.
3. Default scope token MCP: satu token `read` + write opt-in per agent.
4. Laporan: HTML mandiri sebagai format utama; PDF menyusul hanya bila diminta.
5. Pencarian lintas kasus: ditunda sampai ada kebutuhan handoff.
6. Plugin/WASM rule: tidak sekarang; IR deklaratif dulu.
7. Live tail (folder watch `.evtx` hasil `wevtutil epl`): kandidat kuat, tetapi
   setelah F4 agar aturan sekuens siap.
8. Windows support: F6, kecuali ada pengguna yang membutuhkan lebih awal.

---

## 17. Referensi

- `docs/IMPLEMENTATION_LOG.md` — keputusan M0–M5 dan hasil verifikasi.
- `docs/API.md`, `docs/MCP.md`, `docs/CASE_FORMAT.md`, `docs/QUERY.md`,
  `docs/SECURITY.md`, `docs/ARCHITECTURE.md`.
- SigmaHQ rules, MITRE ATT&CK, EVTX-ATTACK-SAMPLES (corpus uji).
