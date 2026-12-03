# PLAN — DR EVTX Workbench

> Versi 3.2 · 2026-12-03 · Menggantikan v3.1. Perubahan dari v3.1: kontradiksi
> gate cache disatukan; definisi kuota (`ukuran_baru`) dikunci; baseline token
> pindah ke F2; format cache menambah versi parser dan path per evidence;
> findings per case mendapat permukaan MCP; clock skew dan cakupan p95
> dinyatakan; F0 (fondasi pengukuran) ditunda dan perbaikan bug-nya dipindah ke
> F1.
> Log implementasi M0–M5: [`docs/IMPLEMENTATION_LOG.md`](docs/IMPLEMENTATION_LOG.md).

## 1. Arah

Workbench DFIR lokal untuk file `.evtx`: tanpa ingestion, tanpa upload,
agent-native (MCP), korelasi yang bisa dijelaskan, output kasus yang bisa
diserahkan.

**Prinsip:** path-only (file `.evtx` tidak disalin/diubah) · hipotesis bukan
kesimpulan (`hypothesis: true` + record penunjuk) · satu evaluator rule untuk
UI/MCP/laporan · read-only secara default · angka sebelum fitur · batas
didokumentasikan, bukan diam-diam.

**Non-goal:** SIEM (ingestion, alerting, multi-tenant), LLM di server, database
eksternal, cloud sync.

## 2. Baseline (diverifikasi ke kode, 2026-12-03)

- **Parse:** chunk sekuensial (`parse.rs`); seluruh `Event` di RAM (message,
  EventData, tiga string `*_hay`); tanpa cache dan cancel.
- **Query:** 9 filter + free text/`/regex/`, sort `time|level`; UI paginasi,
  maks 1000 baris/halaman.
- **Korelasi:** 5 kunci, window 1–86.400 s, maks 200 link, tanpa rantai; nilai
  sentinel (`-`, `SYSTEM`, `127.0.0.1`) tidak difilter dan `process` memakai path
  saja (`correlation.rs`).
- **Findings:** 16 rule JSON, satu evaluator yang berjalan **per evidence**;
  findings per case hanya lewat HTTP `GET /api/cases/{id}/findings`, belum ada
  padanan MCP case-scoped.
- **MCP:** 11 tool, 3 resource + 6 template, 5 prompt, satu bearer token;
  `Envelope` sudah memuat `elapsed_ms`; server dibuat per sesi transport.
- **Case:** manifest v1; kuota 8 evidence × 2 GB, 20 GB total; audit JSONL tanpa
  chain.
- **Bench awal** (195k event sintetis, build release): free text ≈18 ms, regex
  ≈29 ms, `user=` ≈11 ms, RSS ≈290 MB (≈1,5 KB/event; diulang di F0).
- **Bug/utang yang sudah ada:**
  - `dir_bytes()` hanya menghitung file satu level di dalam direktori case, jadi
    `exports/` dan `.cache/` tidak terhitung; `EVTXWB_TOTAL_BYTES` hanya dicek
    saat membuat case, bukan saat menambah evidence atau menulis export.
  - CSV tanpa netralisasi formula.
  - `ARCHITECTURE.md:207` usang.
  - `.github/` masih di-ignore (CI belum jalan); `PLAN.md` sudah dikeluarkan
    dari `.gitignore` pada 2026-12-03.

## 3. Keputusan desain

**D1 — Definisi metrik.** Median 5 run, mesin sama, toleransi regresi 10%;
mesin dan filesystem dicatat di `docs/BENCHMARKS.md`.
- *Cold open* = parse penuh tanpa cache sampai `ready`; *warm open* = cache
  valid sampai `ready`.
- *First page* = permintaan halaman pertama setelah `ready`. Query saat parse
  berjalan bukan tujuan.
- *Query p95* diukur **per tool dan per cakupan**: session-scoped (1M event
  dalam satu evidence) vs case-scoped (total kasus, mis. 8 evidence ×1M). Angka
  di gate selalu menyebut cakupannya; angka case-scoped tidak boleh
  dibandingkan dengan session-scoped.
- Memori = **anon RSS + PSS per event** setelah `ready` dan idle; halaman
  file-backed (mmap) dilaporkan terpisah dan tidak dihitung sebagai
  penghematan. PSS khusus Linux; di Windows dipakai *private working set* dan
  dicatat sebagai metrik terpisah, tidak dibandingkan langsung.

**D2 — Cache (kondisional, lihat spike F0).** Satu file per evidence:
`.cache/<evidence-id>/index-v1.bin` — direktori per evidence agar satu kasus
boleh punya banyak evidence. Header: SHA-256 evidence, `index_version`,
`parser_version` (versi crate + konstanta `EXTRACT_VERSION`), `settings_hash`
(hash setting parsing yang memengaruhi bentuk event), jumlah event, ukuran blok
payload. Body: kolom + payload (message, EventData) berprefiks panjang, tanpa
kompresi; `*_hay` dibangun saat load. Payload menyimpan **teks asli hasil
ekstraksi** — normalisasi hanya pada encoding/struktur, sanitasi tetap dilakukan
saat render/export, bukan saat cache ditulis. Integritas: checksum per blok
(CRC32 cukup untuk deteksi korupsi; SHA-256 hanya untuk evidence), tulis atomik
(tmp + rename + fsync), mode 0600. Bukan sumber kebenaran: rusak/tidak
cocok/kuota habis → fallback parse, open tidak pernah gagal. Cache boleh
di-evict (terlama dulu) sebelum menolak penulisan; evidence dan export tidak
pernah di-evict.

**D3 — Memori.** Bila cache lolos spike: RAM = kolom + `search_hay`;
`message`/EventData dibaca lewat satu accessor (mmap, atau backend RAM bila
cache tidak ada). Estimasi resident:
- tanpa cache: `events × bytes/event` (dari bench) untuk seluruh payload;
- dengan cache: hanya kolom + `search_hay`, halaman mmap tidak dihitung ke
  budget tetapi tetap dilaporkan di RSS/PSS.

Budget proses `EVTXWB_RAM_BUDGET` (default 4 GB): sesi idle di-evict (LRU) dan
dibuka ulang; evidence tunggal ditolak hanya bila **estimasi resident**-nya
melebihi budget — dengan cache, file 2 GB tetap diterima bila kolom + `hay`
muat. Eviksi memprioritaskan sesi yang punya cache valid; sesi tanpa cache
berarti parse ulang. Status sesi `evicted/reloading` terlihat di UI dan API.

**D4 — Dependensi & gate.** Build offline tetap jalan (`cargo fetch` sekali).
Dependensi baru hanya bila gate membutuhkannya, dicatat satu baris di
IMPLEMENTATION_LOG. Kandidat: `memmap2`, `rayon` (sudah transitif), `fs2` atau
`fd-lock` dan `directories` (F6), `cargo-cyclonedx` (F6, tool CI). Tanpa
`criterion`. CI: lihat F6; sampai saat itu gate dijalankan lokal lewat
`scripts/check.sh`.

**D5 — Schema v2.** Diperkenalkan sekali, di F3. Field baru opsional ber-default;
F4 menambah field tanpa bump lagi. Migrasi v1→v2 fungsi murni + test
round-trip; `case.v1.bak` (0600) ditulis sebelum menaikkan versi; build lama
menolak v2. Semua field baru dianggap untrusted saat import (sanitize + batas
panjang).

## 4. Fase

Serial, satu developer. Tiap fase bisa dirilis sendiri. Docs yang diubah sebuah
fase (API, MCP, CASE_FORMAT, QUERY) diperbarui di fase itu.

> **Status F0 (2026-12-03): ditunda.** Pekerjaan pengukuran — generator fixture,
> korpus ground-truth, spike cache, bench 3 ukuran — belum dijalankan; perbaikan
> bug-nya dipindah ke F1. Konsekuensi: gate skala 1 GB (F1), gate multi-host
> (F3), dan gate recall/precision (F4) berstatus **tertunda** sampai F0
> dijalankan. Fase-fase itu tetap boleh dikerjakan, tetapi tidak boleh diklaim
> lulus gate tersebut.

### F0 — Fondasi pengukuran (DITUNDA; 3 minggu bila dijalankan)

1. **Generator fixture 100 MB / 500 MB / 1 GB** (di luar repo). Tidak ada writer
   EVTX di dependensi; pendekatan: duplikasi chunk 64 KB dari file asli +
   patch header file, nomor/ID record, timestamp, dan checksum chunk,
   divalidasi dengan parser evtx. Cadangan: korpus publik besar atau VM Windows
   (`wevtutil`). Hasilkan juga 1 file besar ber-4688.
2. **Korpus ber-ground-truth** (`docs/CORPUS.md`): (a) ≤30 file
   EVTX-ATTACK-SAMPLES dengan label rule per file, plus sumber, lisensi, dan
   atribusi; (b) set multi-host sintetis ≥3 host dengan user/IP/logon/process
   yang saling terkait dan rantai yang diharapkan; (c) set negatif (akun sibuk,
   `svchost` massal, PID reuse, jam miring).
3. **Bench:** perluas pola `tests/filter_bench.rs` (parse dingin/panas, filter
   per kelas, sort, export, korelasi) + `scripts/bench.sh` →
   `docs/BENCHMARKS.md`. Ukur RSS/PSS per event dan token definisi
   (`tools/list` + prompts). Baseline token transkrip **tidak** diukur di sini;
   itu milik F2.
4. **Spike cache (3 hari, satu fixture, format D2 final).**
   Kriteria lanjut (satu aturan, dipakai juga di gate F1):
   `PSS/event ≥30% lebih rendah dari baseline` **dan**
   `warm ≤ min(10 s, 0,25 × cold paralel)` **dan** `cold / warm ≥ 2`.
   Bila gagal: cache payload dibatalkan; F1 hanya parse paralel + pemangkasan
   memori (hapus duplikasi `*_hay`, interning) + budget.

**Gate:** BENCHMARKS terisi untuk 3 ukuran dan reproduksi dalam 10%; korpus
terdaftar dan dapat dimuat; keputusan spike tercatat (lanjut/batal) dengan
angkanya.

### F1 — Skala (4 minggu)

0. **Prasyarat (dari F0, wajib sebelum item lain):**
   - **Kuota rekursif:** `EVTXWB_TOTAL_BYTES` menghitung isi direktori case
     secara rekursif — `case.json`, `.cache/`, `exports/`. Menambah evidence
     **tidak** menambah kuota sebesar ukuran file `.evtx` (path-only); yang
     dicek adalah pertumbuhan manifest. Cache dan export dicek sebesar ukuran
     file aktual saat ditulis. Working set evidence tidak dibatasi env ini;
     batas terpisah `EVTXWB_WORKING_BYTES` ditunda ke F6.
   - Netralisasi formula CSV (sel diawali `=` `+` `-` `@`, tab, CR diberi
     prefiks `'`; hanya CSV).
   - `scripts/check.sh` (`fmt`, `clippy -D warnings`, `test --offline`) dan
     koreksi `ARCHITECTURE.md`.
1. Parse paralel per chunk, merge terurut; cancel (`AtomicBool`) dengan tombol
   di UI dan endpoint API; progress per chunk tetap; export streaming per batch.
2. **Cache tidak dikerjakan di F1 selama F0 ditunda.** Cache hanya dibuka bila
   spike F0 lolos (D2/D3); tanpa spike, tidak ada cache payload.
3. Budget RAM + eviksi sesi (D3); batas waktu regex: `size_limit`, deadline
   dicek tiap 1024 event (default 2 s), error jelas.
4. Tabel UI tetap paginasi.

**Gate sementara (fixture 195k yang ada):** tidak ada regresi >10% dari baseline
§2; cold ≤10 s; cancel berhenti ≤2 s; kuota diuji pada 3 jalur; test formula
injection hijau.

**Gate skala 1 GB (tertunda sampai F0):** cold ≤60 s dan ≥2× lebih cepat dari
baseline; query p95 terindeks ≤80 ms, free text ≤150 ms, regex ≤200 ms. Bila
cache dibuat: warm memenuhi aturan spike di atas, first page (warm) ≤2 s,
PSS/event sesuai kriteria spike, test cache rusak/terpotong/bit-flip tidak
menggagalkan open dan tidak pernah menyajikan payload tak tervalidasi. Bila
tidak: PSS/event ≥20% di bawah baseline lewat pemangkasan.

### F2 — MCP v2 (3 minggu)

- **Cursor** opaque menggantikan `page` (alias deprecated satu rilis); memuat
  `(session|case, generation, offset)`. `generation` naik saat evidence atau
  anotasi berubah; cursor basi ditolak dengan error stabil + `next_action`,
  bukan hasil yang salah. `total/returned/truncated` di semua tool daftar;
  tidak ada respons >200 baris tanpa cursor.
- **Projection** `fields=[...]` hanya di `case_events` dan `get_events`;
  `outputSchema` menandai field opsional. Default ringkas.
- **Satu tool baru:** `get_events(refs ≤50)`. Agregasi: `get_summary`
  diperluas (`kind=top|timeline|gaps`, `by`, `bucket`, mode per case dan per
  evidence); tidak ada tool summary kedua.
- Metadata hanya yang belum ada di `Envelope`; error stabil dengan
  `next_action`.
- **Write opsional:** `--enable-case-tools` dengan token yang sama;
  `annotate_record`, `pin_link` dengan `idempotency_key`, audit, rate limit,
  tanpa delete.
- **Eval:** golden transcript deterministik (`native/tests/mcp_golden.rs`),
  8 skenario skrip, tanpa LLM dan tanpa jaringan. Normalisasi sebelum
  dibandingkan: buang `elapsed_ms`, timestamp, path absolut, dan urutan map
  yang tidak deterministik.

**Gate:** baseline token diukur **di awal F2** dari tool/prompt yang ada
(8 skenario), bukan dari F0. Token definisi (`tools/list` + prompts) naik ≤30%;
token transkrip golden `triage` turun ≥50% dari baseline awal F2. p95 per tool:
session-scoped 1M ≤250 ms; case-scoped 8×1M ≤1 s (khusus `case_events` dan
`get_summary` mode case). 8/8 golden hijau; semua write tercatat di audit.

### F3 — Korelasi (3 minggu)

- **Kebersihan kunci dulu:** filter nilai kosong/sentinel (`-`, `SYSTEM`,
  `LOCAL SERVICE`, `NETWORK SERVICE`, `ANONYMOUS LOGON`; IP `-`, `127.0.0.1`,
  `::1`, `0.0.0.0`, `::`; akun mesin `*$` diberi flag `machine_account` dan
  dikecualikan dari chain default, tetapi tetap muncul di `entity_profile`).
  Berlaku juga untuk `correlation.rs` yang sudah ada.
- `entities.rs`: user, host, ip, process, logon (kunci `(host, logon_id)`),
  service/task. Identitas proses = `(host, path, PID, waktu start)` bila ada;
  path saja tidak pernah menjadi kunci. User dicocokkan apa adanya
  (`CORP\alice` ≠ `FABRIKAM\alice`); alias domain/UPN hanya lewat map manual per
  kasus. Normalisasi lain: case, IPv4-mapped IPv6, trailing dot, path Windows.
- `chain.rs`: `chain(start, depth ≤4, breadth ≤8, window)`. Setiap edge memuat
  dua `record_id`, nilai bersama, Δt, dan jenis edge; urutan berdasarkan Δt dan
  jenis edge (tanpa skor berbobot); batas keras node/edge/waktu + `truncated`;
  `hypothesis: true`.
- Tool MCP `chain` dan `entity_profile`; UI: panel rantai, klik edge → dua
  record asli.
- **Clock skew:** `effective_ts = ts + offset` dipakai untuk correlation, chain,
  sequence, dan semua perhitungan window; `ts` asli tetap ditampilkan. Offset
  hanya manual per sesi (`timeline_adjustments`).
- **Index/graf per case** dibangun sekali dan di-cache; invalidasi saat evidence
  ditambah/dihapus atau offset berubah.
- Schema v2 (D5).

**Gate:** build index 200k record ≤5 s; chain p95 ≤300 ms **setelah index
siap**; set multi-host F0 menghasilkan rantai yang diharapkan tanpa edge palsu;
set negatif lulus; 100% edge berprovenance.

### F4 — Deteksi & triage (3 minggu)

- **Keputusan arsitektur:** rule `sequence` dievaluasi **per case** atas event
  gabungan semua evidence yang diurutkan waktu (memakai `effective_ts` F3),
  dikelompokkan `group_by`. Rule lama tetap per evidence. Satu format
  `findings.json`, satu evaluator dengan dua cakupan.
- **Permukaan MCP case-scoped:** `find_findings` menerima `scope=session|case`
  (default `session`) + `case_id`; setiap event gabungan membawa `session_id`.
  Tanpa ini gate "UI == MCP" tidak bisa lulus.
- **Kunci alert stabil** untuk triage:
  `(rule_id, rule_version, nilai group_by, first_ts, last_ts, evidence id
  terurut)`. `set_triage` memakai kunci ini; alert dihitung ulang dari rule +
  evidence, bukan disimpan sebagai objek.
- Semantik: langkah berurutan dengan `max_gap` antar langkah; `min_count` per
  langkah (default 1); `must_not_see` = predikat yang tidak boleh muncul pada
  `group_by` yang sama di **interval tertutup** antara event pertama dan event
  terakhir langkah (batas ikut diperiksa).
- Rule baru ≤15, hanya dengan predikat konkret: lateral movement (4624 tipe
  3/10, 7045, 4697), persistence (4698, 4720+4732), defense evasion (1102, 104,
  4688 ter-encode). Tiap rule: tag ATT&CK, versi, catatan false positive.
  "Ransomware precursor" ditunda sampai predikatnya konkret.
- Suppression/allowlist berbatas waktu (`rule_overrides`). Triage menyimpan
  **keputusan**, bukan alert turunan: `(rule_id, rule_version, kunci alert,
  status new/confirmed/benign)`. `set_triage` di balik flag write F2.
- Eval di korpus F0: recall dan precision per rule; rule tanpa sampel dilaporkan
  "tidak terukur".

**Gate:** tiap rule terukur punya ≥3 sampel positif dan ≥1 set negatif; recall
≥0,8 dan FP terlapor per rule; satu test sequence lintas dua host; golden
UI == MCP untuk findings dan triage (scope session **dan** case); pack bisa
dimatikan per kasus.

### F5 — Laporan & UX (3 minggu)

- `report.rs`: Markdown + HTML mandiri (CSS print), deterministik (waktu
  pembuatan hanya di footer; urutan kanonik `rule_id, first_seen, record_id`).
  Escaping dipisah: Markdown (`\ * _ [ ] < > |`) dan HTML (`& < > " '`); CSV
  ditangani F1. Isi: metadata kasus, tabel evidence (SHA-256 dari manifest +
  `verified_at`; hash ulang hanya lewat `--verify`), findings ber-ATT&CK, status
  triage, rantai ter-pin, anotasi, caveat, pernyataan custody.
  `verified_at` diisi hanya oleh `--verify`/hash ulang yang berhasil; kosong
  ditampilkan "belum diverifikasi"; parse tidak mengisinya. Tool MCP
  `get_report` (JSON).
- UX, enam item, tanpa virtual scroll (item pertama yang dipotong bila waktu
  habis): XML tree di detail, kolom EventData pilihan, multi-select + copy,
  riwayat query/saved search per kasus, tombol "jelaskan Event ID", bantuan `?`.

**Gate:** laporan 100 findings ≤2 s (hash dari manifest); golden
UI == MCP == laporan; checklist aksesibilitas 10 butir di
`docs/ACCESSIBILITY.md` lulus (fokus keyboard, trap fokus dialog, aria, kontras).

### F6 — Rilis & kepercayaan (3 minggu)

- **CI:** keluarkan `.github/` dari `.gitignore`; workflow Linux + Windows
  (fmt, clippy, test). macOS ditunda.
- **Windows:** path drive letter dan `\\?\`, case-insensitive, config dir
  (`directories`), file lock (`fs2`/`fd-lock`), test izin dibatasi ke Unix
  (didokumentasikan), test untuk path case-insensitive, `\\?\`, dan file lock;
  catatan WSL; `docs/WINDOWS.md`.
- **Supply chain:** `cargo-deny`, `cargo-audit`, SBOM CycloneDX lewat
  `cargo-cyclonedx`, dijalankan di CI, artefak `sbom.cdx.json`.
- **Audit tamper-evident:** append diserialisasi (mutex) dengan `prev_hash`;
  baris lama tanpa chain diterima sebelum penanda `chain_start`;
  `evtx-workbench audit verify` melaporkan baris rusak pertama.
  **Batas:** pemotongan baris terakhir tidak terdeteksi tanpa anchor eksternal;
  hash ekor yang disimpan di bundle yang sama bukan anchor (bundle bisa
  diganti utuh). Simpan hash ekor di luar bundle (tiket/email/file terpisah)
  bila diperlukan, dan tulis residual risk ini; jangan klaim tamper-proof.
- **Custody bundle:** `manifest.json` + laporan + CSV terfilter + hash. File
  `.evtx` tidak disalin; CSV turunan disertakan dan dilabeli sebagai turunan.
  Tanda tangan ditunda.
- Tag, changelog, artefak linux/windows.

**Gate:** suite hijau di CI Linux + Windows; `audit verify` mendeteksi
pengubahan dan penghapusan baris di tengah (test); batas ekor tertulis; SBOM
terbentuk.

## 5. Jadwal

| Fase | Minggu | Kumulatif |
|---|---|---|
| F0 | ditunda | — |
| F1 | 4 | 4 |
| F2 | 3 | 7 |
| F3 | 3 | 10 |
| F4 | 3 | 13 |
| F5 | 3 | 16 |
| F6 | 3 | 19 |

19 minggu aktif untuk satu developer; dengan buffer ±25% ≈ 24 minggu. Bila F0
dijalankan kemudian (3 minggu), total menjadi 22 minggu aktif ≈ 27–28 minggu.
Tidak ada fase yang di-double-book. Bila molor, potong berurutan: UX F5 → audit
chain detail F6 → `entity_profile`. Ketergantungan: F3 butuh F1 dan korpus F0;
F4 butuh F3 (offset, `group_by` entitas); F5 butuh F3 dan F4; F2 boleh ditukar
dengan F1 (hanya gate p95 yang bergantung ke F1).

**Definisi selesai fase:** `scripts/check.sh` hijau, gate angka tercatat di
`docs/BENCHMARKS.md`, gate non-angka (recall/precision/aksesibilitas) tercatat di
`docs/GATES.md`, docs fase diperbarui, tidak ada regresi >10%.

## 6. Ditunda

| Item | Syarat dibuka |
|---|---|
| **F0 — fondasi pengukuran** (generator 1 GB, korpus ground-truth, spike cache, bench 3 ukuran) | Sebelum gate 1 GB/multi-host/recall diklaim; minimal generator 1 GB sebelum F1 dianggap lulus skala |
| `EVTXWB_WORKING_BYTES` | Ada kebutuhan nyata membatasi working set evidence |
| Import Sigma | Setelah F4: daftar ≤50 rule + versi, kepatuhan lisensi DRL, dikompilasi ke format rule yang sama |
| macOS | Ada pengguna; Windows matang dulu |
| `resources/list_changed` | Dibutuhkan klien nyata; butuh bus notifikasi lintas sesi |
| Skor berbobot edge chain | Ada data yang membenarkan bobot |
| Virtual scroll | Hanya bila paginasi dihapus dari UX |
| Subset XPath | Ada permintaan nyata; grammar terbatas |
| Ed25519, multi-token | Threat model dan pemegang kunci jelas |
| Deteksi clock skew otomatis | Ada anchor valid lintas host |
| Live tail, pencarian lintas kasus, WASM, lane per host, diff event, command palette | Belum ada kebutuhan |
| Eval agent berbasis LLM | Opsional/manual, bukan gate |

## 7. Risiko utama

| Risiko | Mitigasi |
|---|---|
| Cache tidak sepadan | Spike F0 dengan kriteria batal; fallback tanpa cache |
| Fixture besar/ground truth tidak jadi | Dikerjakan di F0 sebelum fase yang memakainya |
| F0 ditunda → gate skala/korpus tidak terukur | Gate ditandai tertunda; jangan klaim lulus; jalankan generator 1 GB sebelum rilis skala |
| Korelasi dianggap bukti / edge palsu | `hypothesis`, provenance, filter sentinel, set negatif |
| False positive rule | Set negatif, suppression berbatas waktu, precision terlapor |
| Kuota salah hitung | Rekursif + cek per jalur tulis (F1 prasyarat) |
| Jadwal molor | Tiap fase rilis mandiri; urutan pemotongan di §5 |
| Write tool disalahgunakan | Flag opt-in, audit, idempotency, tanpa delete |
