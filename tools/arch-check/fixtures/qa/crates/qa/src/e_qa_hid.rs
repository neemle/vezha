// EXPECT: none
// S-RAW-0 QA finding 5: the module file below sits in a directory whose name starts with a dot; `collect_rs` never enters it,
// so Rust that `#[path]` reaches is never read (judged in test-arch-gate-qa.sh)
#[path = ".e_qa_hid/x.rs"]
mod hid;
