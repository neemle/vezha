#!/bin/bash
# the d8 trial on a throw-away copy of the tip (nothing committed): the struct and the runtime state leave the root
S=rust-backend/crates/vezha-backend/src
R=/t/d8/$S
mkdir -p /t/d8
cp -a /t/tip/. /t/d8/
cd /s
MR="python3 move-region.py --src-dir $R"
$MR move --src grpc_modes.rs --to grpc_modes/agent_hub.rs --first-item struct:AgentHub --last-item struct:RemoteOnDemand --force-kind --compat "" --header "use super::*;" --no-vis 2>&1 | tail -3
sed -i '/^pub struct AgentHub {/,/^}/ s/^    \([a-z_][a-z_0-9]*\):/    pub(super) \1:/' $R/grpc_modes/agent_hub.rs
echo "fields pub(super): $(sed -n '/^pub struct AgentHub {/,/^}/p' $R/grpc_modes/agent_hub.rs | grep -c '^    pub(super) ')"
$MR move --src grpc_modes.rs --to grpc_modes/runtime_state.rs --first-item struct:GrpcRuntimeState --last-item enum:TokenFate --force-kind --compat "" --header "use super::*;" --no-vis 2>&1 | tail -3
wc -l $R/grpc_modes.rs $R/grpc_modes/agent_hub.rs $R/grpc_modes/runtime_state.rs
