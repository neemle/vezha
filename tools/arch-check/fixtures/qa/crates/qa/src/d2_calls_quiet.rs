// EXPECT: none
// a one-argument execute that is not a statement (an HTTP client, a task executor), and a path-form call of
// something that is not a database method, stay quiet
pub async fn f(c: &C, req: R, plan: Plan) {
    let _ = c.execute(req).await;
    let _ = c.execute(plan.clone()).await;
    let _ = Client::execute(c, req).await;
    let _ = Mutex::lock(&m);
    select! {
        _ = c.execute(plan) => {}
        _ = Client::execute(c, req) => {}
    }
}
