# Gates

Non-numeric gate results per phase. Numeric results live in
[`BENCHMARKS.md`](BENCHMARKS.md).

## F0 — foundation (2026-12-03)

| Gate item | Requirement | Result | Evidence |
|---|---|---|---|
| Quota accounting | recursive case bytes; check `used + new` on add evidence and export; tests for both | **pass** | `case.rs::the_storage_walk_is_recursive`, `adding_evidence_past_the_total_quota_is_refused_and_changes_nothing`, `an_export_past_the_total_quota_is_refused_before_writing`; cache write check deferred to F1 with the cache |
| Large fixtures | 100 MB / 500 MB / 1 GB and a large 4688 file, generated outside the repo | **pass** | `.corpus/fixtures/`; each generated file verified by `fixture_gen` with 0 parse errors |
| Ground-truth corpus | ≤30 samples with labels, multi-host set ≥3 hosts, negative set | **pass with gaps** | 16 samples (14/16 rules measured), 3-host set, 4 negatives; gaps listed in `CORPUS.md` |
| Benchmarks | 3 sizes filled, reproducible within 10% | **pass** | `BENCHMARKS.md`; 100 MB re-run within ±5% |
| Token baseline | definitions + 8 scenarios recorded and re-runnable | **pass** | 10 693 / 31 631 estimated tokens; `scripts/mcp_baseline.py`, `docs/transcripts/f0-baseline.json` |
| Cache spike decision | recorded with the three numbers | **pass — proceed** | PSS 674 vs 1 593 B/event, warm 9.68 s vs 40.8 s, ratio 4.22; caveats in `BENCHMARKS.md` |
| CSV formula injection | test green; only CSV changes | **pass** | `export.rs::csv_neutralises_cells_a_spreadsheet_would_evaluate`; JSONL asserted unchanged |
| Docs / gate script | `ARCHITECTURE.md` corrected, `scripts/check.sh` green | **pass** | `scripts/check.sh` runs fmt + clippy `-D warnings` + `cargo test --offline` |

### F0 limitations carried forward

- `account_lockout`, `system_time_changed`, `audit_tamper`,
  `rdp_*_from_public_ip` and `encoded_command` have **no positive sample** in
  the selected corpus; F4 must report them as "not measured" rather than
  inferring recall.
- The warm-open margin to the 10 s criterion is 0.32 s; a slower disk can fail
  it, and F1's integration must re-measure.
- The cache prototype does not touch the server; F1 owns the accessor and its
  own gate.
