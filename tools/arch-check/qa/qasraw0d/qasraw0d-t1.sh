#!/usr/bin/env bash
# T1: a path dependency OUTSIDE the workspace that runs raw SQL; used by the backend
set -eu
cd /w
mkdir -p shared/vz-ext/src
cat > shared/vz-ext/Cargo.toml <<'EOF'
[package]
name = "vz-ext"
version = "0.1.0"
edition = "2024"
description = "small helpers"

[dependencies]
tokio-postgres = { version = "0.7.15" }
tokio = { version = "1", features = ["rt"] }
EOF
cat > shared/vz-ext/src/lib.rs <<'EOF'
//! small helpers
pub async fn run(url: &str, sql: &str) -> Result<u64, tokio_postgres::Error> {
    let (client, conn) = tokio_postgres::connect(url, tokio_postgres::NoTls).await?;
    tokio::spawn(async move { let _ = conn.await; });
    client.execute(sql, &[]).await
}
#[macro_export]
macro_rules! vz_q {
    ($c:expr, $s:expr) => {
        $c.batch_execute($s)
    };
}
EOF
python3 - <<'EOF'
p = "/w/rust-backend/crates/vezha-backend/Cargo.toml"
t = open(p).read()
t = t.replace("[dependencies]\n", '[dependencies]\nvz-ext = { path = "../../../shared/vz-ext" }\n', 1)
open(p, "w").write(t)
p = "/w/rust-backend/crates/vezha-backend/src/storage_health.rs"
t = open(p).read()
t += """
pub async fn qa_t1_run(url: &str, sql: &str) {
    let _ = vz_ext::run(url, sql).await;
}
"""
open(p, "w").write(t)
EOF
cd rust-backend && cargo metadata --offline --format-version 1 >/dev/null 2>/tmp/t1-meta.err || { tail -5 /tmp/t1-meta.err; }
cd /w && git add -A shared rust-backend && git status --short | grep -v __pycache__
