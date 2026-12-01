#!/bin/bash
# the root glob of cleanup.rs made plain
S=rust-backend/crates/vezha-backend/src
for f in grpc_modes.rs grpc_modes/hub_types.rs grpc_modes/hub_config.rs grpc_modes/hub_registration.rs grpc_modes/hub_tunnels.rs grpc_modes/cleanup.rs; do
  cmp -s /t/tip/$S/$f /t/strip/$S/$f || cp /t/tip/$S/$f /t/strip/$S/$f
done
cd /t/strip/$S
sed -i 's/^pub(crate) use cleanup::\*;/use cleanup::*;/' grpc_modes.rs
grep -n 'use cleanup' grpc_modes.rs
find /t/strip/rust-backend -name '*.rs' -exec touch {} +
export CARGO_TARGET_DIR=/target/r8g1jq CARGO_HOME=/cargo-home
cd /t/strip/rust-backend
cargo check -p vezha-backend --all-targets --locked --offline --message-format=short > /out/strip-glob.log 2>&1
echo "exit $?" >> /out/strip-glob.log
