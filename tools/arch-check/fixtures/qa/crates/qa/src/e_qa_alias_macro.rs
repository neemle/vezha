// EXPECT: diesel-raw-escape=1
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
