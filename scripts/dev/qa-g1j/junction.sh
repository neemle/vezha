#!/bin/bash
# the append attack: the mover on the tree before d6b (the merge commit) WITHOUT lifting the trailing pin lines, and the same with the dev's lift
S=rust-backend/crates/vezha-backend/src
R=/t/pre/$S
cd /s
MR="python3 move-region.py --src-dir $R"
$MR move --src grpc_modes.rs --to grpc_modes/hub_tunnels.rs --items "impl:AgentHub#5,impl:AgentHub#6" --compat "" --header "use super::*;" --no-vis 2>&1 | tail -3
echo "--- tail of hub_tunnels.rs after the plain append (no lift):"
tail -n 8 $R/grpc_modes/hub_tunnels.rs
echo "--- where is the pin module declaration, how many lines:"
grep -n "mod qa_g1i_tunnels_target_tests\|^impl AgentHub" $R/grpc_modes/hub_tunnels.rs
wc -l $R/grpc_modes/hub_tunnels.rs
echo "--- the dev's tip: the same lines:"
grep -n "mod qa_g1i_tunnels_target_tests\|^impl AgentHub" /t/tip/$S/grpc_modes/hub_tunnels.rs
