// EXPECT: unknown-db-sink=1
// KNOWN-GAP: S-RAW-0b QA hole E1: a TYPE alias of `Command` (`type C = std::process::Command;`) is not in the alias table (only `use` renames are), so `C::new("psql")` is not a spawn
type C = std::process::Command;

pub fn f() {
    let _ = C::new("psql");
}
