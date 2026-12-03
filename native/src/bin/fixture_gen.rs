//! Builds a large synthetic `.evtx` out of one real chunk.
//!
//! There is no EVTX writer in the dependency tree, so this tool copies the
//! source chunk in place, rewrites each record's id and the FILETIME behind its
//! rendered `TimeCreated`, repeats the whole chunk to reach the target size and
//! recomputes both CRC32s per chunk plus the file header's. Copying the chunk
//! in place keeps every chunk-relative offset valid, which is what makes the
//! output parse cleanly: pasting individual records elsewhere breaks BinXML
//! template references.
//!
//! The output is not a faithful Windows log — every chunk repeats the same
//! records — but it is structurally valid, and the tool verifies that with this
//! crate's own parser before it reports success. Use it for parse, query,
//! memory and correlation measurements only.
//!
//! ```text
//! cargo run --release --offline --bin fixture_gen -- \
//!     <source.evtx> <out.evtx> <MiB> [step_seconds] [start_offset_seconds] [computer]
//! ```
//!
//! `computer` must have the same character count as the source's `Computer`
//! value: it is patched byte-for-byte in the UTF-16 string table, which keeps
//! every BinXML length field valid. Together with `start_offset_seconds` this
//! builds the per-host files of the multi-host corpus.

use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;

use chrono::DateTime;

const FILE_HEADER_SIZE: usize = 0x1000;
const CHUNK_SIZE: usize = 0x10000;
const CHUNK_HEADER_SIZE: usize = 512;
const TICKS_PER_SECOND: u64 = 10_000_000;
/// Seconds between the Windows epoch (1601) and the Unix epoch (1970).
const WINDOWS_EPOCH_OFFSET: i64 = 11_644_473_600;

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn crc32_pair(first: &[u8], second: &[u8]) -> u32 {
    // The chunk header CRC covers 0..120 and 128..512 as one stream.
    let mut joined = Vec::with_capacity(first.len() + second.len());
    joined.extend_from_slice(first);
    joined.extend_from_slice(second);
    crc32(&joined)
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

/// Converts the RFC3339 `TimeCreated` text the parser renders into the FILETIME
/// value that produced it.
fn filetime_from_xml(text: &str) -> Option<u64> {
    let parsed = DateTime::parse_from_rfc3339(text).ok()?;
    let seconds = i128::from(parsed.timestamp()) + i128::from(WINDOWS_EPOCH_OFFSET);
    let ticks = seconds * 10_000_000 + i128::from(parsed.timestamp_subsec_nanos() / 100);
    u64::try_from(ticks).ok()
}

struct RecordInfo {
    offset: usize,
    size: usize,
    filetime: u64,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: fixture_gen <source.evtx> <out.evtx> <target_mib> [step_seconds]");
        std::process::exit(2);
    }
    let source = fs::read(&args[1]).expect("read source");
    let target_bytes: usize = args[3].parse::<usize>().expect("target MiB") * 1024 * 1024;
    let step_seconds: u64 = args
        .get(4)
        .map(|v| v.parse().expect("step seconds"))
        .unwrap_or(1);
    let start_offset_seconds: u64 = args
        .get(5)
        .map(|v| v.parse().expect("start offset seconds"))
        .unwrap_or(0);
    let computer = args.get(6).cloned();

    if &source[..8] != b"ElfFile\0" || source.len() < FILE_HEADER_SIZE + CHUNK_SIZE {
        panic!("source needs an EVTX header and one full chunk");
    }
    let base = &source[FILE_HEADER_SIZE..FILE_HEADER_SIZE + CHUNK_SIZE];
    if &base[..8] != b"ElfChnk\0" {
        panic!("source chunk magic is wrong");
    }
    let free = u32_at(base, 48) as usize;
    if !(CHUNK_HEADER_SIZE..=CHUNK_SIZE).contains(&free) {
        panic!("source free-space offset {free} is out of range");
    }

    // Raw record boundaries. The record bytes themselves are copied verbatim.
    let mut records: Vec<RecordInfo> = Vec::new();
    let mut pos = CHUNK_HEADER_SIZE;
    while pos + 24 <= free {
        if &base[pos..pos + 4] != b"**\0\0" {
            break;
        }
        let size = u32_at(base, pos + 4) as usize;
        if size < 28 || pos + size > free {
            break;
        }
        if u32_at(base, pos + size - 4) as usize != size {
            panic!("record at {pos} has a mismatched trailing size");
        }
        records.push(RecordInfo {
            offset: pos,
            size,
            filetime: u64_at(base, pos + 16),
        });
        pos += size;
    }
    if records.is_empty() {
        panic!("source chunk has no records");
    }

    // The rendered event time comes from a BinXML substitution value, not from
    // the record header, so ask the parser what each record's `TimeCreated`
    // actually is and patch that FILETIME.
    let mut chunk_data = evtx::EvtxChunkData::new(base.to_vec(), false).expect("source chunk");
    let settings = Arc::new(evtx::ParserSettings::new());
    let mut parsed = chunk_data.parse(settings).expect("source chunk parse");
    let mut xml_times: Vec<Option<u64>> = Vec::with_capacity(records.len());
    let mut source_computer: Option<String> = None;
    for record in parsed.iter() {
        let record = record.expect("source record");
        let xml = record.into_xml().expect("source record xml");
        let time = xml
            .data
            .split("<TimeCreated SystemTime=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .and_then(filetime_from_xml);
        xml_times.push(time);
        if source_computer.is_none() {
            source_computer = xml
                .data
                .split("<Computer>")
                .nth(1)
                .and_then(|rest| rest.split("</Computer>").next())
                .map(str::to_string);
        }
    }
    let computer_patch = match (&computer, &source_computer) {
        (Some(want), Some(have)) if want.chars().count() == have.chars().count() => {
            Some((have.encode_utf16().collect::<Vec<_>>(), want.encode_utf16().collect::<Vec<_>>()))
        }
        (Some(want), Some(have)) => panic!(
            "computer {want:?} has {} chars, source is {have:?} ({} chars); the patch must keep the length",
            want.chars().count(),
            have.chars().count()
        ),
        (Some(_), None) => panic!("source has no <Computer> value to patch"),
        (None, _) => None,
    };
    assert_eq!(
        xml_times.len(),
        records.len(),
        "parser saw a different record count"
    );

    let chunks = target_bytes.saturating_sub(FILE_HEADER_SIZE) / CHUNK_SIZE;
    if chunks == 0 || chunks > u16::MAX as usize {
        panic!("target size needs 1..={} chunks, got {chunks}", u16::MAX);
    }

    let mut header_block = source[..FILE_HEADER_SIZE].to_vec();
    let mut next_id: u64 = 1;
    let mut sequence: u64 = 0;
    let out = fs::File::create(&args[2]).expect("create output");
    let mut out = std::io::BufWriter::with_capacity(CHUNK_SIZE, out);
    out.write_all(&header_block).expect("placeholder header");

    for _ in 0..chunks {
        let mut chunk = base.to_vec();
        let mut chunk_first = 0u64;
        let mut chunk_last = 0u64;
        for (index, info) in records.iter().enumerate() {
            let id = next_id;
            let base_time = xml_times[index];
            let new_time = base_time.unwrap_or(info.filetime)
                + (start_offset_seconds + sequence * step_seconds) * TICKS_PER_SECOND;
            put_u64(&mut chunk, info.offset + 8, id);
            put_u64(&mut chunk, info.offset + 16, new_time);
            // The rendered `TimeCreated` value lives in the substitution array.
            // A zero FILETIME is never a real time, and replacing zero runs
            // would corrupt descriptor tables, so only non-zero values move.
            if let Some(base_time) = base_time.filter(|t| *t != 0) {
                let needle = base_time.to_le_bytes();
                let mut i = 24;
                while i + 8 <= info.size {
                    if chunk[info.offset + i..info.offset + i + 8] == needle {
                        put_u64(&mut chunk, info.offset + i, new_time);
                    }
                    i += 1;
                }
            }
            if chunk_first == 0 {
                chunk_first = id;
            }
            chunk_last = id;
            next_id += 1;
            sequence += 1;
        }

        if let Some((source_units, want_units)) = &computer_patch {
            // UTF-16, same length: only the code units change, never a length.
            let mut source_bytes = Vec::with_capacity(source_units.len() * 2);
            let mut want_bytes = Vec::with_capacity(want_units.len() * 2);
            for unit in source_units {
                source_bytes.extend_from_slice(&unit.to_le_bytes());
            }
            for unit in want_units {
                want_bytes.extend_from_slice(&unit.to_le_bytes());
            }
            let mut i = 0;
            while i + source_bytes.len() <= chunk.len() {
                if chunk[i..i + source_bytes.len()] == source_bytes[..] {
                    chunk[i..i + source_bytes.len()].copy_from_slice(&want_bytes);
                }
                i += 1;
            }
        }

        put_u64(&mut chunk, 8, chunk_first);
        put_u64(&mut chunk, 16, chunk_last);
        put_u64(&mut chunk, 24, chunk_first);
        put_u64(&mut chunk, 32, chunk_last);
        put_u32(&mut chunk, 120, 0);
        let free_space = u32_at(&chunk, 48) as usize;
        let events_crc = crc32(&chunk[CHUNK_HEADER_SIZE..free_space]);
        put_u32(&mut chunk, 52, events_crc);
        let header_crc = crc32_pair(&chunk[..120], &chunk[128..CHUNK_HEADER_SIZE]);
        put_u32(&mut chunk, 124, header_crc);
        out.write_all(&chunk).expect("write chunk");
    }

    put_u64(&mut header_block, 8, 0);
    put_u64(&mut header_block, 16, (chunks - 1) as u64);
    put_u64(&mut header_block, 24, next_id);
    put_u32(&mut header_block, 32, 0x80);
    put_u32(&mut header_block, 120, 0);
    header_block[42..44].copy_from_slice(&(chunks as u16).to_le_bytes());
    let file_header_crc = crc32(&header_block[..120]);
    put_u32(&mut header_block, 124, file_header_crc);

    let mut out = out.into_inner().expect("flush chunks");
    out.seek(SeekFrom::Start(0)).expect("seek header");
    out.write_all(&header_block).expect("write header");
    out.sync_all().expect("fsync");
    drop(out);

    // A fixture that does not parse cleanly is worse than no fixture: every
    // benchmark built on it would be measuring a different thing.
    let outcome = evtx_workbench::parse::parse_file(Path::new(&args[2]), |_, _, _| {})
        .unwrap_or_else(|e| panic!("generated file does not parse: {e}"));
    let errors = outcome.stats.errors;
    let events = outcome.events.len();
    if errors != 0 {
        panic!("generated file has {errors} parse errors; do not use it");
    }
    println!(
        "wrote {} ({} bytes, {} chunks, {} events, {} parse errors)",
        args[2],
        FILE_HEADER_SIZE + chunks * CHUNK_SIZE,
        chunks,
        events,
        errors
    );
}
