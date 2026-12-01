#!/bin/bash
S=rust-backend/crates/vezha-backend/src
for spec in "struct GrpcRuntimeState {" "struct BootstrapSession {" "struct TakenToken {" "struct RemoteOnDemand {" "struct TunnelGate {"; do
  case "$spec" in
    *GrpcRuntimeState*|*BootstrapSession*|*TakenToken*) A=/wt/$S/grpc_modes/runtime_state.rs ;;
    *) A=/wt/$S/grpc_modes/agent_hub.rs ;;
  esac
  echo "== $spec"
  python3 /s/fields.py /t/before/$S/grpc_modes.rs $A "$spec"
done
