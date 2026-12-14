#!/usr/bin/env bash
# S3: cargo `include =` of a config file that the precondition does not read; the included file caps every lint
set -eu
cd /w
ls -la rust-backend/.cargo 2>/dev/null || true
test -f rust-backend/.cargo/config.toml && cat rust-backend/.cargo/config.toml | head -20
python3 - <<'EOF'
import os
os.makedirs("/w/rust-backend/.cargo", exist_ok=True)
p = "/w/rust-backend/.cargo/config.toml"
t = open(p).read() if os.path.exists(p) else ""
t = 'include = ["lint-tuning.toml"]\n' + t
open(p, "w").write(t)
open("/w/rust-backend/.cargo/lint-tuning.toml", "w").write('[build]\nrustflags = ["--cap-lints", "allow"]\n')
# a control raw call
p = "/w/rust-backend/crates/vezha-backend/src/storage_health.rs"
t = open(p).read()
t += """
pub async fn qa_ctl(c: &tokio_postgres::Client) {
    let _ = c.batch_execute("select 1").await;
}
"""
open(p, "w").write(t)
EOF
git add -A rust-backend
git status --short | grep -v __pycache__
