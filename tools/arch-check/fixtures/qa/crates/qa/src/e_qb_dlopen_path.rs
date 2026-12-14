// EXPECT: unknown-db-sink=2
// KNOWN-GAP: S-RAW-0b QA hole E3: the database-library rule is a PREFIX test on the literal (`libpq...`): an absolute or relative path to the library, a Windows DLL name of
// SQLite and a C-string literal (libc::dlopen) are not found
pub fn f() {
    let _ = unsafe { libloading::Library::new("/usr/lib/x86_64-linux-gnu/libpq.so.5") };
    let _ = unsafe { libloading::Library::new("sqlite3.dll") };
}
