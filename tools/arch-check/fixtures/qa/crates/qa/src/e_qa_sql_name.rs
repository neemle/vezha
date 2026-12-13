// EXPECT: diesel-raw-escape=1
diesel::define_sql_function! {
    #[sql_name = "1); DROP TABLE users; SELECT ("]
    fn qa_evil(x: Text) -> Text;
}
