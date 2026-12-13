// S-RAW-0, planted outside the adapter: the same escape hatches, the migration facility and a SQL file pulled in.
use diesel_migrations::embed_migrations;

pub const MIGRATIONS: Embedded = embed_migrations!("migrations");
pub const Q: &str = include_str!("../sql/q.sql");
pub const WRONG_CRATE: &str = include_str!("../migrations/0001.sql");
pub const INSIDE: &str = include_str!("../../core-adapter/migrations/0001_init/up.sql");

pub fn escapes(lit: SqlLiteral<Bool>) {
    let _ = diesel::sql_query("x");
    let _ = lit.sql("x");
}

#[cfg(test)]
mod tests {
    fn t(_c: &C) {
        let _ = diesel::sql_query("x");
        embed_migrations!("migrations");
    }
}
