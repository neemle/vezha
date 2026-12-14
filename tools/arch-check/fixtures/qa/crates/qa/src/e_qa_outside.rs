// EXPECT: none
// S-RAW-0 QA finding 5: the module file is OUTSIDE every crate directory (`#[path]` may point anywhere); only the directories of
// the configured crates are read, so the Rust it holds is never scanned (judged in test-arch-gate-qa.sh)
#[path = "../../../outside/x.rs"]
mod outside;
