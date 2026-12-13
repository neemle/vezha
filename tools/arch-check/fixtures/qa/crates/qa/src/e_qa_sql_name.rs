// EXPECT: diesel-raw-escape=1
// KNOWN-GAP: S-RAW-0 QA finding 3: `#[sql_name = ".."]` is spliced into the statement verbatim; a typed binding (decision D7) can carry raw SQL text. A value that is not a plain (schema-qualified) identifier is what the rule would have to read
diesel::define_sql_function! {
    #[sql_name = "1); DROP TABLE users; SELECT ("]
    fn qa_evil(x: Text) -> Text;
}
