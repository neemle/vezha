// EXPECT: diesel-raw-escape=6
// S-RAW-0: escape hatches inside macro bodies, both the comma-list kind (syn sees the expressions) and the free-form
// kind (the token scanner)
pub async fn f(a: A) {
    let _ = format!("{:?}", diesel::sql_query("x"));
    let _ = vec![a.sql("x")];
    select! {
        v = async { sql_query("x") } => { drop(v) }
        v = async { a.sql("x") } => { drop(v) }
        v = async { sql::<Bool>("x") } => { drop(v) }
        v = async { diesel::sql_query("x") } => { drop(v) }
    }
}
