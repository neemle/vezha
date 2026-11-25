/// SELECT * FROM x in a doc comment is not code.
pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

pub fn prose() -> [&'static str; 2] {
    ["Select a server from the list", "insert a server"]
}
