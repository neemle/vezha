#!/bin/bash
# usage: strip_j.sh CATEGORIES LOG [ONLY]   (tree /t/strip; files restored from /t/tip first)
S=rust-backend/crates/vezha-backend/src
for f in grpc_modes.rs grpc_modes/hub_types.rs grpc_modes/hub_config.rs grpc_modes/hub_registration.rs grpc_modes/hub_tunnels.rs grpc_modes/cleanup.rs; do
  cmp -s /t/tip/$S/$f /t/strip/$S/$f || cp /t/tip/$S/$f /t/strip/$S/$f
done
python3 /s/strip_words.py /t/main/$S /t/tip/$S /t/strip/$S "$1" $3 > $2.strip 2>&1
head -1 $2.strip
find /t/strip/rust-backend -name '*.rs' -exec touch {} +
export CARGO_TARGET_DIR=/target/r8g1jq CARGO_HOME=/cargo-home
cd /t/strip/rust-backend
cargo check -p vezha-backend --all-targets --locked --offline --message-format=short > $2 2>&1
echo "exit $?" >> $2
