// EXPECT: unknown-db-sink=1
// KNOWN-GAP: S-RAW-0b QA hole E1: `Command::new` as a function value (`.map(Command::new)`) is not a call: only the call form is judged
pub fn f() {
    let _ = Some("psql").map(std::process::Command::new);
}
