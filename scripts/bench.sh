#!/usr/bin/env bash
# Runs the F0 file benchmark over the generated fixtures.
# Regenerate the fixtures first with scripts/corpus.sh.
set -euo pipefail
cd "$(dirname "$0")/.."

FIXTURES="${EVTXWB_BENCH_DIR:-.corpus/fixtures}"
cargo build --release --offline --manifest-path native/Cargo.toml --bin bench
BIN=native/target/release/bench

echo "machine: $(lscpu | awk -F: '/Model name/{print $2}' | xargs), $(nproc) threads, $(uname -r)"
for name in evtx_100mb evtx_500mb evtx_1gb evtx_1gb_4688; do
    file="$FIXTURES/$name.evtx"
    if [ -f "$file" ]; then
        echo "== $name"
        "$BIN" "$file"
    else
        echo "== $name: missing ($file)" >&2
    fi
done
