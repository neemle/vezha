// EXPECT: layer-edge=1 forbidden-crate-use=1 db-handle-outside-adapter=1
pub use crate::ad_thing::Thing;
pub use sqlx::PgPool;
