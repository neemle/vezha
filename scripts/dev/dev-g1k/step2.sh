#!/bin/bash
cd /wt
S=rust-backend/crates/vezha-backend/src
R=/wt/$S
MR="python3 scripts/dev/move-region.py --src-dir $R"
$MR move --src grpc_modes.rs --to grpc_modes/runtime_state.rs --first-item struct:GrpcRuntimeState --last-item enum:TokenFate --force-kind --compat "" --header "use super::*;" --no-vis 2>&1 | tail -3
wc -l $R/grpc_modes.rs $R/grpc_modes/runtime_state.rs
