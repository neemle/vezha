// S-RAW-0, planted in the ADAPTER (the older raw-SQL rules do not see a statement-less escape hatch, and the adapter was
// the blind spot of the others): six raw-string escape hatches of the ORM, one `diesel-raw-escape` finding each.
// The migration facility is allowed here (negative control: no embed-migrations-outside-adapter).
use diesel_migrations::embed_migrations;

pub const MIGRATIONS: Embedded = embed_migrations!("migrations");

pub fn escapes(conn: &mut Conn, lit: SqlLiteral<Bool>, pass: &mut Pass) {
    let _ = diesel::sql_query("x");
    let _ = diesel::dsl::sql::<Bool>("x ~ 'y'");
    let _ = lit.sql("x");
    pass.push_sql(" FILTER (WHERE ");
    let _ = Statement::from_string(backend, "x");
}

#[cfg(test)]
mod tests {
    // the informational twin: counted and printed, never failing
    fn t() {
        let _ = diesel::sql_query("x");
    }
}
