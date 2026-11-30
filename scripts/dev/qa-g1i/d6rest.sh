#!/bin/bash
# the trial of d6-rest on the O1b merge tree (run8-g1i + run8-int17, markers only in the two baselines): blocks 5 and 6
# of the split impl AgentHub (21 methods) are appended to grpc_modes/hub_tunnels.rs; what does the compiler name?
export CARGO_TARGET_DIR=/target/r8g1iq CARGO_HOME=/cargo-home
S=rust-backend/crates/vezha-backend/src
rm -rf /t/m17d /w/d6rest.done
cp -a /t/m17 /t/m17d
cd /t/tip/scripts/dev
python3 move-region.py --src-dir /t/m17d/$S move --src grpc_modes.rs --to grpc_modes/hub_tunnels.rs --items "impl:AgentHub#5,impl:AgentHub#6" --compat "" --header "use super::*;" --no-vis > /w/d6-move.log 2>&1
cat /w/d6-move.log
python3 move-region.py verify-methods --before /t/m17/$S --after /t/m17d/$S --impl "impl AgentHub" --ignore-order --allow-visibility --loose > /w/d6-verify.log 2>&1
tail -3 /w/d6-verify.log
wc -l /t/m17d/$S/grpc_modes.rs /t/m17d/$S/grpc_modes/hub_tunnels.rs
find /t/m17d/rust-backend -name '*.rs' -exec touch {} +
cd /t/m17d/rust-backend
cargo check --workspace --all-targets --locked --offline --message-format=short > /w/d6-check1.log 2>&1
echo "exit $?" >> /w/d6-check1.log
grep -E "^(error|warning)|: error|: warning" /w/d6-check1.log | cut -c1-200 | sort | uniq -c | sort -rn | head -40
echo done > /w/d6rest.done
