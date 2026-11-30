#!/bin/bash
# struct-literal probes: TunnelGuard (a `pub` type whose fields are `pub(super)` since G1h) named by a literal from outside grpc_modes and from a sibling child
# (the earlier probe modules are unplugged first: a typeck error elsewhere would hide the privacy pass, which is where E0451 is reported)
export CARGO_TARGET_DIR=/target/r8g1hq CARGO_HOME=/cargo-home
S=rust-backend/crates/vezha-backend/src
LIT='#![allow(unused, dead_code)]
fn qa_lit_tunnel_guard() {
    let _ = crate::grpc_modes::TunnelGuard {
        senders: todo!(),
        session_id: todo!(),
        stream_ended: todo!(),
        stall: todo!(),
        server_id: todo!(),
        generation: todo!(),
        input_mode: todo!(),
    };
}
'
for t in mainp tipp; do
  d=/t/$t/$S
  for f in main.rs http/mod.rs bootstrap/mod.rs grpc_modes.rs grpc_modes/agent_stream.rs; do
    sed -i '/^#\[cfg(test)\]$/{N;/mod qa_pr_/d}' $d/$f
  done
  printf '%s' "$LIT" > $d/qa_pr_lit_top.rs
  printf '%s' "$LIT" > $d/grpc_modes/qa_pr_lit_in.rs
  grep -q 'qa_pr_lit_top' $d/main.rs || printf '\n#[cfg(test)]\nmod qa_pr_lit_top;\n' >> $d/main.rs
  grep -q 'qa_pr_lit_in' $d/grpc_modes.rs || printf '\n#[cfg(test)]\nmod qa_pr_lit_in;\n' >> $d/grpc_modes.rs
  cd /t/$t/rust-backend
  cargo check -p vezha-backend --tests --locked --offline --message-format=short > /w/lit-$t.log 2>&1
  echo "== $t: errors in the literal probes (top = outside grpc_modes, in = a sibling child)"
  grep -E 'qa_pr_lit_(top|in)' /w/lit-$t.log | sed -E 's/^[^ ]*qa_pr_lit_(top|in)\.rs:([0-9]+):[0-9]+: /\1 line \2 /' | cut -c1-150 | sort | uniq -c
  echo "(total error lines: $(grep -c 'error' /w/lit-$t.log))"
done
