#!/bin/bash
# the free part of d6 on a copy of the tip: blocks 4, 6 and 9 (the tunnels blocks that O1b does not touch) to grpc_modes/hub_tunnels.rs
set -e
S=rust-backend/crates/vezha-backend/src
mkdir -p /t/d6/$S
cp -r /t/tip/$S/. /t/d6/$S/
cd /t/tip/scripts/dev
MR="python3 move-region.py --src-dir /t/d6/$S"
$MR move --src grpc_modes.rs --to grpc_modes/hub_tunnels.rs --items "impl:AgentHub#4,impl:AgentHub#6,impl:AgentHub#9" --compat "" --header "use super::*;" --no-vis 2>&1 | tail -3
python3 move-region.py verify-methods --before /t/tip/$S --after /t/d6/$S --impl "impl AgentHub" --ignore-order --allow-visibility --loose --expect-methods 95 2>&1 | tail -4
wc -l /t/d6/$S/grpc_modes/hub_tunnels.rs /t/d6/$S/grpc_modes.rs
