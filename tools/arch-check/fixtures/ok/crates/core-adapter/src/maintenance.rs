use tokio_postgres::Client;

pub fn vacuum(client: &Client) {
    let _ = client.batch_execute("VACUUM ANALYZE t");
    let _ = "VACUUM ANALYZE t";
}
