// EXPECT: raw-sql-call=3
// KNOWN-GAP: the call written as a path (Client::execute(c, ..)) is not a method call; only the method-call form is seen
// the call written as a path (UFCS), not as a method call
pub async fn f(c: &C, s: &str) {
    Client::execute(c, s, &[]).await;
    GenericClient::batch_execute(c, s).await;
    <C as GenericClient>::query(c, s, &[]).await;
}
