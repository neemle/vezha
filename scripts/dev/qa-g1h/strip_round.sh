#!/bin/bash
# usage: strip_round.sh CATEGORIES LOG   (tree /t/strip, files restored from /t/tip first)
S=rust-backend/crates/vezha-backend/src
for f in grpc_modes.rs grpc_modes/hub_types.rs grpc_modes/eviction.rs grpc_modes/tunnel_guard.rs grpc_modes/hub_publish.rs grpc_modes/hub_ingest.rs grpc_modes/hub_commands.rs; do
  cmp -s /t/tip/$S/$f /t/strip/$S/$f || cp /t/tip/$S/$f /t/strip/$S/$f
done
python3 /job/strip_words.py /t/main/$S /t/tip/$S /t/strip/$S "$1" $3 > $2.strip 2>&1
head -1 $2.strip
export CARGO_TARGET_DIR=/target/r8g1hq CARGO_HOME=/cargo-home
cd /t/strip/rust-backend
cargo check -p vezha-backend --all-targets --locked --offline --message-format=short > $2 2>&1
echo "exit $?" >> $2
