#!/usr/bin/env bash
# Regenerates the F0 corpus sets from the selected samples.
# Samples themselves are downloaded by hand; see docs/CORPUS.md.
set -euo pipefail
cd "$(dirname "$0")/.."

DENSE=".corpus/samples/Command and Control__DE_RDP_Tunnel_5156.evtx"
LOGONS="native/tests/fixtures/DE_RDP_Tunneling_4624.evtx"
TOKEN=".corpus/samples/Privilege Escalation__security_4624_4673_token_manip.evtx"

for required in "$DENSE" "$LOGONS" "$TOKEN"; do
    if [ ! -f "$required" ]; then
        echo "missing $required; see docs/CORPUS.md for how to fetch the samples" >&2
        exit 1
    fi
done

cargo build --release --offline --manifest-path native/Cargo.toml --bin fixture_gen
BIN=native/target/release/fixture_gen
mkdir -p .corpus/fixtures .corpus/multihost .corpus/negative

# Scale fixtures (each verifies itself: it refuses to print success on a parse error).
"$BIN" "$DENSE" .corpus/fixtures/evtx_100mb.evtx 100 1
"$BIN" "$DENSE" .corpus/fixtures/evtx_500mb.evtx 500 1
"$BIN" "$DENSE" .corpus/fixtures/evtx_1gb.evtx 1000 1
"$BIN" "$TOKEN" .corpus/fixtures/evtx_1gb_4688.evtx 1000 1

# Multi-host positive set: same events, different Computer, +0/+60/+120 s.
"$BIN" "$DENSE" .corpus/multihost/PC01.evtx 100 1 0 PC01.example.corp
"$BIN" "$DENSE" .corpus/multihost/PC02.evtx 100 1 60 PC02.example.corp
"$BIN" "$DENSE" .corpus/multihost/PC03.evtx 100 1 120 PC03.example.corp

# Negative set: busy account and clock skew, both with 0 findings.
"$BIN" "$LOGONS" .corpus/negative/busy_logons_20mb.evtx 20 1 0
"$BIN" "$LOGONS" .corpus/negative/PC04_skew_24h.evtx 20 1 86400 PC04.example.corp
# Mass-svchost negative; it does fire audit_log_cleared (1102) by design.
"$BIN" "$DENSE" .corpus/negative/svchost_mass_20mb.evtx 20 1 0

echo "corpus ready under .corpus/"
