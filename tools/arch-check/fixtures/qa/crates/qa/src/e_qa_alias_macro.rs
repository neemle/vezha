// EXPECT: diesel-raw-escape=1
// KNOWN-GAP: S-RAW-0 QA finding 1: the module alias with a TURBOFISH (it compiles as it stands) inside a free-form macro body or `select!`: the token scanner has no alias branch, and `use diesel::dsl as d;` itself is no finding
macro_rules! id {
    ($($t:tt)*) => {
        $($t)*
    };
}

id! {
    use diesel::dsl as d;
    pub fn f() {
        let _ = d::sql::<Bool>("x = 1");
    }
}
