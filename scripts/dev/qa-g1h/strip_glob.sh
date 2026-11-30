#!/bin/bash
# round 4: the two pub(crate) globs of the root become plain
S=rust-backend/crates/vezha-backend/src
for f in grpc_modes.rs grpc_modes/hub_types.rs grpc_modes/eviction.rs grpc_modes/tunnel_guard.rs grpc_modes/hub_publish.rs grpc_modes/hub_ingest.rs grpc_modes/hub_commands.rs; do
  cmp -s /t/tip/$S/$f /t/strip/$S/$f || cp /t/tip/$S/$f /t/strip/$S/$f
done
cd /t/strip/$S
sed -i 's/^pub(crate) use hub_types::\*;/use hub_types::*;/; s/^pub(crate) use tunnel_guard::\*;/use tunnel_guard::*;/' grpc_modes.rs
grep -n 'use hub_types\|use tunnel_guard' grpc_modes.rs
export CARGO_TARGET_DIR=/target/r8g1hq CARGO_HOME=/cargo-home
cd /t/strip/rust-backend
cargo check -p vezha-backend --all-targets --locked --offline --message-format=short > /w/strip-glob.log 2>&1
echo "exit $?" >> /w/strip-glob.log
grep -E 'error(\[|:)' /w/strip-glob.log | sed -E 's/^[^ ]+ //' | cut -c1-150 | sort | uniq -c | sort -rn | head -40
