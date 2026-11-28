#!/bin/bash
set -e
cd "$(dirname "$0")"

BIN="native/target/release/evtx-workbench"
if [ ! -x "$BIN" ]; then
    cargo build --release --manifest-path native/Cargo.toml
fi

exec "$BIN" "$@"
