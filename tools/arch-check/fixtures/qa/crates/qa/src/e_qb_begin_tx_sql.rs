// EXPECT: diesel-raw-escape=2
// SQL") executes the string as given: a raw-SQL entry point that is neither `sql_query`, `sql`, `push_sql` nor `batch_execute` by name (the escape-hatch inventory is incomplete)
pub fn sync_raw<C>(c: &mut C, stmt: &str) -> diesel::QueryResult<()>
where
    C: diesel::Connection<TransactionManager = diesel::connection::AnsiTransactionManager>,
{
    diesel::connection::AnsiTransactionManager::begin_transaction_sql(c, stmt)
}

pub async fn async_raw<C>(c: &mut C, stmt: &str) -> diesel::QueryResult<()>
where
    C: diesel_async::AsyncConnection<TransactionManager = diesel_async::AnsiTransactionManager> + Send,
{
    diesel_async::AnsiTransactionManager::begin_transaction_sql(c, stmt).await
}
