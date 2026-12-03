#!/usr/bin/env bash
# Local gate used until CI exists (F6). Every phase must leave this green.
set -euo pipefail
cd "$(dirname "$0")/../native"

cargo fmt --check
cargo clippy --offline --all-targets -- -D warnings
cargo test --offline
