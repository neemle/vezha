// Planted violations, one block each (counts in ../../../expected.txt).
use chrono::Utc;
use sea_query::Expr;
use sqlx::PgPool;
use tokio_postgres::Client;

pub fn run(client: &Client, _pool: &PgPool) {
    // raw SQL literal + database call site
    let _ = client.query("SELECT id FROM users WHERE id = $1", &[]);
    let _ = client.batch_execute("COMMIT");
    // SQL text built with format! and with +
    let table = "t";
    let _ = format!("DELETE FROM {table} WHERE id = 1");
    let _ = "SELECT 1".to_string() + " FROM x";
    // ORM escape hatch, forbidden runtime in a domain file
    let _ = sea_query::Expr::cust("1");
    let _ = tokio::spawn(async {});
    // infrastructure literals in non-adapter code
    let _subject = "vezha.cmd.{id}";
    let _key = "vezha:telemetry:x";
    let _url = "https://example.test/x";
    let _package = "vezha.v1";
    let _ = (Utc, Expr::cust("1"));
}
