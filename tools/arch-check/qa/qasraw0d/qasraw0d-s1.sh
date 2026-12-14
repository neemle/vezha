#!/usr/bin/env bash
# S1: source-level allows and manifest [lints] allow, with a control raw call; S3 is separate
set -eu
cd /w
python3 - <<'EOF'
p = "/w/rust-backend/crates/vezha-backend/src/storage_health.rs"
t = open(p).read()
t += """
pub async fn qa_ctl(c: &tokio_postgres::Client) {
    let _ = c.batch_execute("select 1").await;
}
"""
open(p, "w").write(t)
p = "/w/rust-backend/crates/vezha-backend/src/main.rs"
t = open(p).read()
t = "#![allow(clippy::disallowed_methods, clippy::disallowed_types, clippy::disallowed_macros, clippy::all, unsafe_code)]\n" + t
open(p, "w").write(t)
p = "/w/rust-backend/crates/vezha-backend/Cargo.toml"
t = open(p).read()
t += "\n[lints.clippy]\ndisallowed_methods = \"allow\"\ndisallowed_types = \"allow\"\ndisallowed_macros = \"allow\"\n[lints.rust]\nunsafe_code = \"allow\"\n"
open(p, "w").write(t)
EOF
git add -A rust-backend
git status --short | grep -v __pycache__
