// Test code: raw SQL here is counted as informational only.
fn t(client: &Client) {
    let _ = client.query("SELECT 1 FROM t", &[]);
}
