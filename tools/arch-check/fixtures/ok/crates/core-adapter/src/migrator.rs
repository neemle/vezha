// S-RAW-0 negative controls: the migration facility is allowed in the adapter crate, and the typed DSL has no escape hatch.
use diesel::prelude::*;
use diesel_migrations::{EmbeddedMigrations, embed_migrations};

pub const MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations");

pub fn count(conn: &mut Conn) -> i64 {
    let _ = 1_i32.into_sql::<Integer>();
    users::table.filter(users::id.eq(1)).count().get_result(conn)
}

#[cfg(test)]
mod tests {
    // informational twin: one escape hatch in test code
    fn t() {
        let _ = diesel::sql_query("x");
    }
}
