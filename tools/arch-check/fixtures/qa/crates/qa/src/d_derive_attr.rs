// EXPECT: forbidden-crate-use=1
// KNOWN-GAP: attributes are skipped wholesale (visit_attribute), so a persistence derive on a domain type is invisible
#[derive(sqlx::FromRow)]
pub struct Row { pub id: i64 }
