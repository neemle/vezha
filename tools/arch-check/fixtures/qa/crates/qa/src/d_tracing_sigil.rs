// EXPECT: layer-edge=1 forbidden-crate-use=1
// KNOWN-GAP: tracing field syntax (`name = %expr`, `?expr`) does not parse as an expression list, so the
// whole macro body falls back to a token scan that only looks at string literals and `.call(` shapes
pub fn f() {
    tracing::info!(who = %crate::ad_thing::name(), e = ?redis::RedisError::from(1));
}
