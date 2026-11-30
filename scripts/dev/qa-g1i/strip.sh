#!/bin/bash
# strip the two inserted visibility words from hub_tunnels.rs in /t/q2 (restored from /t/tip2 afterwards) and let the compiler name them
export CARGO_TARGET_DIR=/target/r8g1iq CARGO_HOME=/cargo-home
S=rust-backend/crates/vezha-backend/src
F=/t/q2/$S/grpc_modes/hub_tunnels.rs
cp /t/tip2/$S/grpc_modes/hub_tunnels.rs $F
sed -i 's/pub(super) async fn close_stalled_tunnel/async fn close_stalled_tunnel/; s/pub(super) async fn pass_tunnel_gate/async fn pass_tunnel_gate/' $F
diff <(cat /t/tip2/$S/grpc_modes/hub_tunnels.rs) $F > /w/strip2-diff.txt
touch $F
cd /t/q2/rust-backend
cargo check -p vezha-backend --bin vezha-backend --locked --offline --message-format=short > /w/strip2-bin.log 2>&1
echo "exit $?" >> /w/strip2-bin.log
cargo check -p vezha-backend --tests --locked --offline --message-format=short > /w/strip2-test.log 2>&1
echo "exit $?" >> /w/strip2-test.log
cp /t/tip2/$S/grpc_modes/hub_tunnels.rs $F
touch $F
echo done > /w/strip2.done
