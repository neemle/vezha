// EXPECT: raw-sql-call=3
// the call written as a path (UFCS), not as a method call
pub async fn f(c: &C, s: &str) {
    Client::execute(c, s, &[]).await;
    GenericClient::batch_execute(c, s).await;
    <C as GenericClient>::query(c, s, &[]).await;
}
