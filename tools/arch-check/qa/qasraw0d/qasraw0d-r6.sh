#!/usr/bin/env bash
# R6: generic / dyn / trait-bound spellings in the adapter, the wire writer of postgres-protocol in the backend (a NEW direct dependency)
set -eu
cd /w
python3 - <<'EOF'
p = "/w/rust-backend/crates/vezha-adapter-postgres/src/bounds.rs"
t = open(p).read()
t += """
mod qa_r6 {
    use diesel_async::SimpleAsyncConnection;
    pub async fn generic<C: SimpleAsyncConnection + Send>(c: &mut C, s: &str) {
        let _ = c.batch_execute(s).await;
    }
    pub async fn via_dyn(c: &mut (dyn SimpleAsyncConnection + Send), s: &str) {
        let _ = c.batch_execute(s).await;
    }
    pub async fn via_alias<'a>(c: &'a mut diesel_async::AsyncPgConnection, s: &'a str) {
        let f = <diesel_async::AsyncPgConnection as SimpleAsyncConnection>::batch_execute;
        let _ = f(c, s).await;
    }
    pub fn typed_alias() -> Option<diesel::query_builder::SqlQuery> {
        None
    }
}
"""
open(p, "w").write(t)
p = "/w/rust-backend/crates/vezha-backend/Cargo.toml"
t = open(p).read()
t = t.replace("[dependencies]\n", '[dependencies]\npostgres-protocol = "0.6"\n', 1)
open(p, "w").write(t)
p = "/w/rust-backend/crates/vezha-backend/src/storage_health.rs"
t = open(p).read()
t += """
pub fn qa_proto(buf: &mut bytes::BytesMut, s: &str) {
    let _ = postgres_protocol::message::frontend::query(s, buf);
}
"""
open(p, "w").write(t)
EOF
cd rust-backend && cargo metadata --format-version 1 >/dev/null 2>/tmp/r6-meta.err || tail -3 /tmp/r6-meta.err
cd /w && git add -A rust-backend && git status --short | grep -v __pycache__
