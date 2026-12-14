// EXPECT: unknown-db-sink=1
// KNOWN-GAP: S-RAW-0b QA hole E1: `<std::process::Command>::new("psql")`: a path with a qualified self type has the single segment `new`; the spawn rule only reads `Command::new`
pub fn f() {
    let _ = <std::process::Command>::new("psql");
}
