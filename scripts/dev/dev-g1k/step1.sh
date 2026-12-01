#!/bin/bash
cd /wt
S=rust-backend/crates/vezha-backend/src
R=/wt/$S
MR="python3 scripts/dev/move-region.py --src-dir $R"
$MR move --src grpc_modes.rs --to grpc_modes/agent_hub.rs --first-item struct:AgentHub --last-item struct:RemoteOnDemand --force-kind --compat "" --header "use super::*;" --no-vis 2>&1 | tail -3
sed -i '/^pub struct AgentHub {/,/^}/ s/^    \([a-z_][a-z_0-9]*\):/    pub(super) \1:/' $R/grpc_modes/agent_hub.rs
echo "fields pub(super): $(sed -n '/^pub struct AgentHub {/,/^}/p' $R/grpc_modes/agent_hub.rs | grep -c '^    pub(super) ')"
wc -l $R/grpc_modes.rs $R/grpc_modes/agent_hub.rs
