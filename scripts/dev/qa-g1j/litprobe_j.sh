#!/bin/bash
# struct-literal probes on the tip: Registration (pub(super) since G1j d1-rest, 5 pub(super) fields) and StreamCleanup / CleanupParts named
# by a literal from outside grpc_modes (top) and from a sibling child (in)
export CARGO_TARGET_DIR=/target/r8g1jq CARGO_HOME=/cargo-home
S=rust-backend/crates/vezha-backend/src
LIT='#![allow(unused, dead_code)]
fn qa_lit_stream_cleanup() {
    let _ = crate::grpc_modes::StreamCleanup { parts: todo!() };
}
'
d=/t/pt/$S
for f in main.rs http/mod.rs bootstrap/mod.rs grpc_modes.rs grpc_modes/agent_stream.rs; do
  sed -i '/^#\[cfg(test)\]$/{N;/mod qa_pr_/d}' $d/$f
done
printf '%s' "$LIT" > $d/qa_pr_lit_top.rs
printf '%s' "$LIT" > $d/grpc_modes/qa_pr_lit_in.rs
grep -q 'qa_pr_lit_top' $d/main.rs || printf '\n#[cfg(test)]\nmod qa_pr_lit_top;\n' >> $d/main.rs
grep -q 'qa_pr_lit_in' $d/grpc_modes.rs || printf '\n#[cfg(test)]\nmod qa_pr_lit_in;\n' >> $d/grpc_modes.rs
cd /t/pt/rust-backend
find /t/pt/rust-backend -name '*.rs' -exec touch {} +
cargo check -p vezha-backend --tests --locked --offline --message-format=short > /out/lit-pt.log 2>&1
echo "== tip: errors in the literal probes (top = outside grpc_modes, in = a sibling child)" > /out/lit-result.txt
grep -E 'qa_pr_lit_(top|in)' /out/lit-pt.log | sed -E 's/^[^ ]*qa_pr_lit_(top|in)\.rs:([0-9]+):[0-9]+: /\1 line \2 /' | cut -c1-170 | sort | uniq -c >> /out/lit-result.txt
echo "(total error lines: $(grep -c 'error' /out/lit-pt.log))" >> /out/lit-result.txt
echo done > /out/lit.done
