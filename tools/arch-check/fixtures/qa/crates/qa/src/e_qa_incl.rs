// EXPECT: none
// S-RAW-0 QA finding 6: the module file below is declared `#[cfg(test)]` AND included by production code (`include!`): it is
// compiled into production, the checker classes it as test code (judged in test-arch-gate-qa.sh)
#[cfg(test)]
mod hid_inner;

pub mod prod {
    include!("e_qa_incl/hid_inner.rs");
}
