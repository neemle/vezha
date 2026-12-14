// EXPECT: none
// S-RAW-0: the same escape hatches in test code are the informational twin (diesel-raw-escape-test), never counted
#[cfg(test)]
mod tests {
    fn t(a: A) {
        let _ = diesel::sql_query("x");
        let _ = a.sql("x");
    }
}

#[cfg(test)]
fn helper() {
    let _ = sql_query("x");
}
