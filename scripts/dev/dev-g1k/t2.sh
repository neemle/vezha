#!/bin/bash
cd /wt/rust-backend
find /wt/rust-backend -name '*.rs' -exec touch {} +
cargo test -p vezha-backend --bin vezha-backend --locked --offline --no-fail-fast -- source_corpus qa_g1 policy::qa_g1b nats_wire the_licence_paths upstream_text_guard hub_ agent_hub mint_token grpc_ingress > /out/t2.log 2>&1
echo "rc=$?" >> /out/t2.log
cargo test -p vezha-adapter-redis --locked --offline --no-fail-fast > /out/t2r.log 2>&1
echo "rc=$?" >> /out/t2r.log
grep -E "test result|FAILED|failed|rc=" /out/t2.log /out/t2r.log | head -30
