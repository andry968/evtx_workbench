//! F0 cache spike: writes and loads the D2 `index-v1.bin` for one evidence.
//!
//! This is a prototype, not the server's cache path. It measures exactly the
//! two questions the spike asks — how much resident memory the columns +
//! `search_hay` representation costs per event when the payload lives in an
//! mmap-backed file, and how long a warm open takes — on a fixture the caller
//! supplies. The server keeps parsing normally until F1 integrates this.
//!
//! ```text
//! cargo run --release --offline --bin cache_spike -- cold <evidence.evtx> <index.bin>
//! cargo run --release --offline --bin cache_spike -- warm <evidence.evtx> <index.bin>
//! ```
//!
//! Format (little endian):
//!
//! | offset | size | field |
//! |---|---|---|
//! | 0 | 8 | magic `EVTXWBC1` |
//! | 8 | 4 | `index_version` (1) |
//! | 12 | 4 | reserved, zero |
//! | 16 | 32 | SHA-256 of the evidence file |
//! | 48 | 32 | `settings_hash` |
//! | 80 | 8 | `parser_version` hash |
//! | 88 | 8 | event count |
//! | 96 | 8 | columns offset |
//! | 104 | 8 | columns length |
//! | 112 | 8 | payload offset |
//! | 120 | 8 | payload length |
//! | 128 | 4 | columns CRC32 |
//! | 132 | 4 | payload CRC32 |
//! | 136 | 4 | header CRC32 (bytes 0..136) |
//! | 140 | 4 | reserved, zero |
//!
//! The header stays inside the first 4096 bytes, so the payload begins on a
//! page boundary and mmap reads are page-aligned.

use std::fs;
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use evtx_workbench::model::SessionData;
use evtx_workbench::parse;
use memmap2::Mmap;
use sha2::{Digest, Sha256};

const MAGIC: &[u8; 8] = b"EVTXWBC1";
const HEADER_SIZE: usize = 4096;
const INDEX_VERSION: u32 = 1;
const EXTRACT_VERSION: u32 = 1;
const SETTINGS: &str = "ParserSettings::default;extract=1";

struct CachedEvent {
    record_id: String,
    event_id: u32,
    level: u8,
    time: String,
    ts: i64,
    source: Arc<str>,
    channel: Arc<str>,
    computer: Arc<str>,
    task: Arc<str>,
    notable: bool,
    chunk: u32,
    rec_no: u64,
    message: (u32, u32),
    data: (u32, u32),
    search_hay: Box<str>,
}

fn read_kb(path: &str, field: &str) -> Option<u64> {
    let text = fs::read_to_string(path).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(field) {
            return rest.trim().trim_end_matches(" kB").trim().parse().ok();
        }
    }
    None
}

fn memory() -> (u64, Option<u64>) {
    let rss = read_kb("/proc/self/status", "VmRSS:").unwrap_or(0) * 1024;
    let pss = read_kb("/proc/self/smaps_rollup", "Pss:");
    (rss, pss.map(|kb| kb * 1024))
}

fn sha256_hex_file(path: &Path) -> String {
    let bytes = fs::read(path).expect("read evidence for hashing");
    let digest = Sha256::digest(&bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn hash8(text: &str) -> [u8; 8] {
    let digest = Sha256::digest(text.as_bytes());
    digest[..8].try_into().unwrap()
}

fn parser_version_hash() -> [u8; 8] {
    hash8(&format!(
        "{};extract={EXTRACT_VERSION}",
        env!("CARGO_PKG_VERSION")
    ))
}

fn hash32(text: &str) -> [u8; 32] {
    Sha256::digest(text.as_bytes()).into()
}

fn put_str(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&(value.len() as u32).to_le_bytes());
    out.extend_from_slice(value.as_bytes());
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn write_index(path: &Path, data: &SessionData, evidence_sha: &str) -> std::io::Result<usize> {
    let mut columns = Vec::with_capacity(data.events.len() * 96);
    // The payload is streamed to a temp file: holding it in RAM would double
    // the process's memory during a cold run and make the spike measurement
    // about the generator's buffer instead of the cache.
    let payload_tmp = path.with_extension("payload.tmp");
    let mut payload_file = BufWriter::with_capacity(1 << 20, fs::File::create(&payload_tmp)?);
    let mut payload_len: u64 = 0;
    for ev in &data.events {
        put_str(&mut columns, &ev.record_id);
        put_u32(&mut columns, ev.event_id);
        columns.push(ev.level.order());
        put_str(&mut columns, &ev.time);
        put_u64(&mut columns, ev.ts.unwrap_or(i64::MIN) as u64);
        put_str(&mut columns, &ev.source);
        put_str(&mut columns, &ev.channel);
        put_str(&mut columns, &ev.computer);
        put_str(&mut columns, &ev.task);
        columns.push(u8::from(ev.notable));
        put_u32(&mut columns, ev.chunk);
        put_u64(&mut columns, ev.rec_no);
        let message_offset = payload_len as u32;
        payload_file.write_all(ev.message.as_bytes())?;
        payload_len += ev.message.len() as u64;
        put_u32(&mut columns, message_offset);
        put_u32(&mut columns, ev.message.len() as u32);
        let data_offset = payload_len as u32;
        let mut data_bytes = Vec::with_capacity(64);
        put_u32(&mut data_bytes, ev.data.len() as u32);
        for (key, value) in ev.data.iter() {
            put_str(&mut data_bytes, key);
            put_str(&mut data_bytes, value);
        }
        payload_file.write_all(&data_bytes)?;
        payload_len += data_bytes.len() as u64;
        put_u32(&mut columns, data_offset);
        put_u32(&mut columns, data_bytes.len() as u32);
    }
    payload_file.flush()?;
    drop(payload_file);

    let mut header = vec![0u8; HEADER_SIZE];
    header[..8].copy_from_slice(MAGIC);
    header[8..12].copy_from_slice(&INDEX_VERSION.to_le_bytes());
    header[16..48].copy_from_slice(&hex_to_bytes(evidence_sha));
    header[48..80].copy_from_slice(&hash32(SETTINGS));
    header[80..88].copy_from_slice(&parser_version_hash());
    header[88..96].copy_from_slice(&(data.events.len() as u64).to_le_bytes());
    header[96..104].copy_from_slice(&(HEADER_SIZE as u64).to_le_bytes());
    header[104..112].copy_from_slice(&(columns.len() as u64).to_le_bytes());
    let payload_offset = HEADER_SIZE + columns.len();
    header[112..120].copy_from_slice(&(payload_offset as u64).to_le_bytes());
    header[120..128].copy_from_slice(&payload_len.to_le_bytes());
    header[128..132].copy_from_slice(&crc32fast::hash(&columns).to_le_bytes());
    let payload_crc = {
        let mut hasher = crc32fast::Hasher::new();
        let mut file = fs::File::open(&payload_tmp)?;
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        hasher.finalize()
    };
    header[132..136].copy_from_slice(&payload_crc.to_le_bytes());
    let header_crc = crc32fast::hash(&header[..136]);
    header[136..140].copy_from_slice(&header_crc.to_le_bytes());

    let tmp = path.with_extension("tmp");
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut out = BufWriter::with_capacity(1 << 20, fs::File::create(&tmp)?);
    out.write_all(&header)?;
    out.write_all(&columns)?;
    let mut payload = fs::File::open(&payload_tmp)?;
    std::io::copy(&mut payload, &mut out)?;
    out.flush()?;
    drop(out);
    fs::remove_file(&payload_tmp)?;
    fs::rename(&tmp, path)?;
    Ok((HEADER_SIZE as u64 + columns.len() as u64 + payload_len) as usize)
}

fn hex_to_bytes(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("sha256 hex");
    }
    out
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let slice = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        slice
    }
    fn u8(&mut self) -> u8 {
        self.take(1)[0]
    }
    fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.take(4).try_into().unwrap())
    }
    fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.take(8).try_into().unwrap())
    }
    fn string(&mut self) -> String {
        let len = self.u32() as usize;
        String::from_utf8_lossy(self.take(len)).into_owned()
    }
}

fn load_index(path: &Path, evidence: &Path) -> Result<Vec<CachedEvent>, String> {
    let file = fs::File::open(path).map_err(|e| e.to_string())?;
    let mmap = unsafe { Mmap::map(&file) }.map_err(|e| e.to_string())?;
    if mmap.len() < HEADER_SIZE || &mmap[..8] != MAGIC {
        return Err("bad magic".into());
    }
    if u32_at(&mmap, 8) != INDEX_VERSION {
        return Err("index_version mismatch".into());
    }
    let header_crc = crc32fast::hash(&mmap[..136]);
    if header_crc != u32_at(&mmap, 136) {
        return Err("header CRC mismatch".into());
    }
    let expected_evidence = &mmap[16..48];
    let actual_evidence = hex_to_bytes(&sha256_hex_file(evidence));
    if expected_evidence != actual_evidence {
        return Err("evidence SHA-256 mismatch".into());
    }
    if mmap[48..80] != hash32(SETTINGS) {
        return Err("settings_hash mismatch".into());
    }
    if mmap[80..88] != parser_version_hash() {
        return Err("parser_version mismatch".into());
    }
    let count = u64_at(&mmap, 88) as usize;
    let columns_offset = u64_at(&mmap, 96) as usize;
    let columns_len = u64_at(&mmap, 104) as usize;
    let payload_offset = u64_at(&mmap, 112) as usize;
    let payload_len = u64_at(&mmap, 120) as usize;
    let columns = &mmap[columns_offset..columns_offset + columns_len];
    let payload = &mmap[payload_offset..payload_offset + payload_len];
    if crc32fast::hash(columns) != u32_at(&mmap, 128) {
        return Err("columns CRC mismatch".into());
    }
    if crc32fast::hash(payload) != u32_at(&mmap, 132) {
        return Err("payload CRC mismatch".into());
    }

    let mut reader = Reader {
        bytes: columns,
        pos: 0,
    };
    let mut events = Vec::with_capacity(count);
    for _ in 0..count {
        let record_id = reader.string();
        let event_id = reader.u32();
        let level = reader.u8();
        let time = reader.string();
        let ts = reader.u64() as i64;
        let source: Arc<str> = Arc::from(reader.string());
        let channel: Arc<str> = Arc::from(reader.string());
        let computer: Arc<str> = Arc::from(reader.string());
        let task: Arc<str> = Arc::from(reader.string());
        let notable = reader.u8() != 0;
        let chunk = reader.u32();
        let rec_no = reader.u64();
        let message_offset = reader.u32() as usize;
        let message_len = reader.u32() as usize;
        let data_offset = reader.u32() as usize;
        let data_len = reader.u32() as usize;

        // Build `search_hay` exactly like the live parser: every payload value
        // is lowercased once at load and never again per query.
        let message = &payload[message_offset..message_offset + message_len];
        let mut data_reader = Reader {
            bytes: &payload[data_offset..data_offset + data_len],
            pos: 0,
        };
        let data_count = data_reader.u32() as usize;
        let mut hay = String::with_capacity(message_len + data_len + 64);
        hay.push_str(&String::from_utf8_lossy(message));
        hay.push(' ');
        hay.push_str(&event_id.to_string());
        hay.push(' ');
        hay.push_str(&source);
        hay.push(' ');
        hay.push_str(&computer);
        hay.push(' ');
        hay.push_str(&channel);
        for _ in 0..data_count {
            let _key = data_reader.string();
            let value = data_reader.string();
            hay.push(' ');
            hay.push_str(&value);
        }
        events.push(CachedEvent {
            record_id,
            event_id,
            level,
            time,
            ts: if ts == i64::MIN { i64::MIN } else { ts },
            source,
            channel,
            computer,
            task,
            notable,
            chunk,
            rec_no,
            message: (message_offset as u32, message_len as u32),
            data: (data_offset as u32, data_len as u32),
            search_hay: hay.to_lowercase().into_boxed_str(),
        });
    }
    // Touch the payload the way an exporter would: one pass over every message
    // and every data value, so the measurement includes the pages that a real
    // warm open would fault in for the haystack.
    let mut total = 0usize;
    for ev in &events {
        let (mo, ml) = ev.message;
        let (doff, dlen) = ev.data;
        total += payload[mo as usize..(mo + ml) as usize].len();
        let mut data_reader = Reader {
            bytes: &payload[doff as usize..(doff + dlen) as usize],
            pos: 0,
        };
        let count = data_reader.u32() as usize;
        for _ in 0..count {
            total += data_reader.string().len();
            total += data_reader.string().len();
        }
    }
    std::hint::black_box(total);
    // Read every column once. This is both a round-trip sanity check and the
    // reason the fields exist: the spike's point is the cost of keeping them.
    let mut digest: u64 = 0;
    for ev in &events {
        digest = digest
            .wrapping_add(ev.record_id.len() as u64)
            .wrapping_add(ev.time.len() as u64)
            .wrapping_add(ev.source.len() as u64)
            .wrapping_add(ev.channel.len() as u64)
            .wrapping_add(ev.computer.len() as u64)
            .wrapping_add(ev.task.len() as u64)
            .wrapping_add(ev.event_id as u64)
            .wrapping_add(ev.chunk as u64)
            .wrapping_add(ev.rec_no)
            .wrapping_add(ev.ts as u64)
            .wrapping_add(u64::from(ev.level))
            .wrapping_add(u64::from(ev.notable));
    }
    std::hint::black_box(digest);
    Ok(events)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: cache_spike cold|warm <evidence.evtx> <index.bin>");
        std::process::exit(2);
    }
    let mode = args[1].as_str();
    let evidence = PathBuf::from(&args[2]);
    let index = PathBuf::from(&args[3]);
    let (_rss_before, pss_before) = memory();

    match mode {
        "cold" => {
            let started = Instant::now();
            let outcome = parse::parse_file(&evidence, |_, _, _| {}).expect("parse");
            let data: SessionData =
                parse::finalize(outcome.events, outcome.stats, evidence.as_path());
            let cold_ms = started.elapsed().as_secs_f64() * 1000.0;
            let sha = sha256_hex_file(&evidence);
            let write_started = Instant::now();
            let bytes = write_index(&index, &data, &sha).expect("write index");
            let write_ms = write_started.elapsed().as_secs_f64() * 1000.0;
            std::thread::sleep(Duration::from_millis(250));
            let (rss, pss) = memory();
            println!(
                "cold events={} cold_ms={cold_ms:.1} index_bytes={bytes} write_ms={write_ms:.1} rss={rss} pss={:?} pss_per_event={:.0}",
                data.events.len(),
                pss,
                pss.map(|p| (p.saturating_sub(pss_before.unwrap_or(0))) as f64
                    / data.events.len().max(1) as f64)
                    .unwrap_or(0.0)
            );
        }
        "warm" => {
            let started = Instant::now();
            let events = match load_index(&index, &evidence) {
                Ok(events) => events,
                Err(e) => {
                    println!("warm fallback reason={e}");
                    std::process::exit(0);
                }
            };
            let warm_ms = started.elapsed().as_secs_f64() * 1000.0;
            std::thread::sleep(Duration::from_millis(250));
            let (rss, pss) = memory();
            let hay: usize = events.iter().map(|e| e.search_hay.len()).sum();
            println!(
                "warm events={} warm_ms={warm_ms:.1} rss={rss} pss={:?} pss_per_event={:.0} hay_bytes_per_event={:.0}",
                events.len(),
                pss,
                pss.map(|p| (p.saturating_sub(pss_before.unwrap_or(0))) as f64
                    / events.len().max(1) as f64)
                    .unwrap_or(0.0),
                hay as f64 / events.len().max(1) as f64
            );
        }
        _ => panic!("mode must be cold or warm"),
    }
}
