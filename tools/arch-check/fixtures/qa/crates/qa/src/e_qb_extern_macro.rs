// EXPECT: unknown-db-sink=2
// KNOWN-GAP: S-RAW-0b QA hole E2: a foreign-function block spelled inside a macro_rules! body (expanded by the macro call) is a token tree: the `extern` rule reads items only
macro_rules! libpq {
    () => {
        unsafe extern "C" {
            fn PQexec(c: *mut u8, q: *const i8) -> *mut u8;
        }
    };
}
libpq!();
