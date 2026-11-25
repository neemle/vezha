// EXPECT: forbidden-crate-use=1 db-handle-outside-adapter=1
// fixed (QA-fix 5): derive attributes are scanned for paths (a persistence derive on a domain type)
#[derive(sqlx::FromRow)]
pub struct Row { pub id: i64 }
