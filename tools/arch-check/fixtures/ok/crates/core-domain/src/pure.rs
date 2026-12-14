/// SELECT * FROM x in a doc comment is not code.
pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

pub fn prose() -> [&'static str; 3] {
    ["Select a server from the list", "insert a server", "vezha.v1"]
}

pub fn http_query(request: Request) -> Request {
    // reqwest-style .query(&[..]) has ONE argument: not a database call
    request.query(&[("a", "b")])
}

#[cfg(test)]
mod tests {
    // SQL in test code is informational: one literal, one call
    fn t(client: &Client) {
        let _ = client.query("SELECT 1 FROM t", &[]);
    }
}

// S-RAW-0 look-alikes that are not escape hatches: a local `sql` helper with two arguments, a variable and a typed call
pub fn sql(a: i32, b: i32) -> i32 {
    let sql_query = a + b;
    sql_query
}
