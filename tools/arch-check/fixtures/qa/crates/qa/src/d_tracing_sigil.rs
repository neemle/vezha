// EXPECT: layer-edge=1 forbidden-crate-use=1
// fixed (QA-fix 2): tracing field syntax (name = %expr) falls back to the token scanner, which counts paths
pub fn f() {
    tracing::info!(who = %crate::ad_thing::name(), e = ?redis::RedisError::from(1));
}
