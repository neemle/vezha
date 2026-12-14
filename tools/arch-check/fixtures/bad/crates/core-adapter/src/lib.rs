// An adapter in the Postgres-adapter globs: raw SQL here is NOT exempt, it is the interim debt counter
// (raw-sql-in-adapter). Infrastructure literals and driver paths are allowed in an adapter.
use axum::Router;

pub mod engine;

pub fn store(client: &tokio_postgres::Client) {
    let _ = client.query("SELECT 1 FROM t", &[]);
    let _subject = "vezha.cmd.x";
    let _router: Option<Router> = None;
}
