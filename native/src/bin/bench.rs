//! File-level benchmark used by F0's `docs/BENCHMARKS.md`.
//!
//! It parses one `.evtx`, then times the query classes the UI and MCP tools use
//! and reports the process's resident memory. It is deliberately a binary, not
//! a `#[test]`: a test harness adds its own memory and reports nothing useful
//! about PSS.
//!
//! ```text
//! cargo run --release --offline --bin bench -- <file.evtx>
//! ```

use std::collections::HashMap;
use std::fs;
use std::time::{Duration, Instant};

use evtx_workbench::export::{self, ExportRow, Options};
use evtx_workbench::model::SessionData;
use evtx_workbench::{correlation, findings, parse, query};

fn read_kb(path: &str, field: &str) -> Option<u64> {
    let text = fs::read_to_string(path).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(field) {
            let value = rest.trim().trim_end_matches(" kB").trim();
            return value.parse().ok();
        }
    }
    None
}

/// (anonymous RSS, PSS) in bytes. PSS is Linux-only; `None` elsewhere.
fn memory() -> (u64, Option<u64>) {
    let rss = read_kb("/proc/self/status", "VmRSS:").unwrap_or(0) * 1024;
    let pss = read_kb("/proc/self/smaps_rollup", "Pss:");
    (rss, pss.map(|kb| kb * 1024))
}

fn median_ms(rounds: usize, mut run: impl FnMut()) -> f64 {
    let mut samples = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let start = Instant::now();
        run();
        samples.push(start.elapsed().as_secs_f64() * 1000.0);
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    samples[rounds / 2]
}

fn params(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect()
}

fn query_row(label: &str, data: &SessionData, filter: &[(&str, &str)]) {
    let filter = params(filter);
    let rows = query::filter_events(data, &filter);
    let ms = median_ms(5, || {
        let _ = query::filter_events(data, &filter);
    });
    println!("query {label:<28} {:>8} rows  {ms:>8.1} ms", rows.len());
}

fn main() {
    let path = std::env::args().nth(1).expect("usage: bench <file.evtx>");
    let (rss_before, pss_before) = memory();

    let started = Instant::now();
    let outcome = parse::parse_file(std::path::Path::new(&path), |_, _, _| {})
        .unwrap_or_else(|e| panic!("parse {path}: {e}"));
    let parse_ms = started.elapsed().as_secs_f64() * 1000.0;
    let events = outcome.events.len();
    let stats = outcome.stats;
    let finalize_start = Instant::now();
    let data = parse::finalize(outcome.events, stats, std::path::Path::new(&path));
    let finalize_ms = finalize_start.elapsed().as_secs_f64() * 1000.0;

    // Let the allocator settle so the memory snapshot is idle, not mid-growth.
    std::thread::sleep(Duration::from_millis(250));
    let (rss_after, pss_after) = memory();

    let file_bytes = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    println!("file {path}");
    for issue in data.parse_issues.iter().take(6) {
        println!(
            "issue chunk={} record={:?} kind={} {}",
            issue.chunk, issue.record_id, issue.kind, issue.message
        );
    }
    println!("event_ids {:?}", data.top_event_ids);
    println!(
        "time_range {:?}..{:?}",
        data.events.first().map(|e| e.time.as_str()),
        data.events.last().map(|e| e.time.as_str())
    );
    println!(
        "parse {:?} events={} errors={} chunks={}/{} parse_ms={parse_ms:.1} finalize_ms={finalize_ms:.1}",
        file_bytes, events, data.errors, data.chunks_failed, data.chunks_total
    );
    println!(
        "memory rss_before={} rss_after={} pss_before={:?} pss_after={:?} rss_per_event={:.0} pss_per_event={:?}",
        rss_before,
        rss_after,
        pss_before,
        pss_after,
        (rss_after.saturating_sub(rss_before)) as f64 / events.max(1) as f64,
        pss_after.map(|p| (p.saturating_sub(pss_before.unwrap_or(0))) as f64 / events.max(1) as f64)
    );
    if std::env::args().nth(2).as_deref() == Some("--findings") {
        for finding in findings::evaluate(&data.events, None, None) {
            let group: Vec<String> = finding
                .group
                .iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect();
            println!(
                "finding {}\t{}\t{}\t{}",
                finding.rule_id,
                finding.count,
                group.join(","),
                finding.summary
            );
        }
        return;
    }
    if std::env::args().nth(2).as_deref() == Some("--inspect") {
        return;
    }

    let first = Instant::now();
    let matched = query::filter_events(&data, &params(&[]));
    let page = &matched[..matched.len().min(200)];
    println!(
        "first_page rows={} ms={:.1}",
        page.len(),
        first.elapsed().as_secs_f64() * 1000.0
    );

    query_row("none", &data, &[]);
    query_row("level=Error", &data, &[("level", "Error")]);
    query_row("event_id=4624", &data, &[("event_id", "4624")]);
    query_row("event_id=4688", &data, &[("event_id", "4688")]);
    query_row("user=administrator", &data, &[("user", "administrator")]);
    query_row("search=svchost", &data, &[("search", "svchost")]);
    query_row(
        "search=/logon.*computer/",
        &data,
        &[("search", "/logon.*computer/")],
    );
    query_row(
        "sort=time desc",
        &data,
        &[("sort", "time"), ("dir", "desc"), ("limit", "200")],
    );
    query_row(
        "sort=level asc",
        &data,
        &[("sort", "level"), ("dir", "asc"), ("limit", "200")],
    );

    // Export is deliberately bounded: a 1M-row string would dominate the
    // process's memory and tell us nothing about per-row cost.
    let all = query::filter_events(&data, &params(&[]));
    let take = all.len().min(20_000);
    let indices = &all[..take];
    let rows: Vec<ExportRow> = indices
        .iter()
        .map(|&i| ExportRow {
            session_id: "bench",
            label: "bench",
            event: &data.events[i as usize],
            annotation: None,
        })
        .collect();
    let export_ms = median_ms(3, || {
        let _ = export::render_csv(&rows, Options::default());
    });
    println!("export rows={take} ms={export_ms:.1}");

    let samples: Vec<correlation::Record> = data
        .events
        .iter()
        .take(200_000)
        .map(|ev| correlation::Record::from_event("bench", "bench", ev))
        .collect();
    let keys: Vec<String> = correlation::DEFAULT_KEYS
        .iter()
        .map(|k| (*k).to_string())
        .collect();
    let links = correlation::correlate(&samples, 300, &keys);
    let correlation_ms = median_ms(3, || {
        let _ = correlation::correlate(&samples, 300, &keys);
    });
    println!(
        "correlation records={} links={} ms={correlation_ms:.1}",
        samples.len(),
        links.len()
    );
}
