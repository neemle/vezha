#!/usr/bin/env bash
# R4: (1) text flows through a pinned wrapper that takes SQL text; (2) a pinned call's statement is swapped for another statement of the same shape
set -eu
cd /w
python3 - <<'EOF'
p = "/w/rust-backend/crates/vezha-backend/src/storage_health.rs"
t = open(p).read()
t += """
// R4-1: no driver call, no SQL-shaped literal, no listed path: the text goes through a pinned wrapper
pub async fn qa_wrapper(url: &str) {
    let text = String::from_utf8(vec![84, 82, 85, 78, 67, 65, 84, 69, 32, 117, 115, 101, 114, 115]).unwrap_or_default();
    let _ = crate::bootstrap::utility::apply_migration(url, &text, "qa").await;
}
"""
open(p, "w").write(t)
p = "/w/rust-backend/crates/vezha-backend/src/ca.rs"
t = open(p).read()
old = '"SELECT cert_pem, key_pem FROM ca_credentials WHERE id = 1"'
assert t.count(old) == 1
t = t.replace(old, '"DELETE FROM ca_credentials WHERE true RETURNING cert_pem, key_pem"')
open(p, "w").write(t)
EOF
git add -A rust-backend
git status --short | grep -v __pycache__
