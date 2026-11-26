// EXPECT: raw-sql-literal=4 sql-interpolated=1
// raw strings with different hash counts, multi-line, and inside nested macro calls
pub fn f() {
    let _a = r#"SELECT "id" FROM t"#;
    let _b = r##"UPDATE t SET a = '"#' WHERE b = 1"##;
    let _c = vec![r#"DELETE
    FROM t
    WHERE x = 1"#];
    let _d = Some(Box::new(format!(r#"INSERT INTO t VALUES ({})"#, 1)));
}
