// EXPECT: diesel-raw-escape=1
// KNOWN-GAP: S-RAW-0b QA hole B1: a typed-binding macro under a `use` rename (`use diesel::define_sql_function as dsf;`) is judged by its last path segment `dsf`: the place rule never sees it
use diesel::define_sql_function as dsf;

dsf! {
    fn lower(x: Text) -> Text;
}
