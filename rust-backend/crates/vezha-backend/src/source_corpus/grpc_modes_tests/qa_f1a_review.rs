//! VEZHA-37 F1a QA and TL review: holes found in the surface guard of `qa_f1a.rs` and closed here.
//!
//! * F1A-Q1: the guard read the PRODUCTION text of the root, which the corpus cuts at the first `#[cfg(test)] mod` line
//!   (line 152 of the root). A `pub(crate) use` (or a glob, or a `pub use`) written below it, among the test modules and
//!   the two test seams, was in no text a guard read: the surface changed and every test stayed green. The guard reads the
//!   whole root now, and the tail below the cut is pinned to hold no re-export and no glob at all.
//! * F1A-Q2: the reader was line-based. A nested list (`a::{b, c::{d}}` read as the rows `a::c::{d` and `e}`: loud but
//!   wrong), `use` and its path on two lines, two statements on one line, or `pub(crate)use` could hide a name or be
//!   misread; a `#[cfg(not(test))]` above a line was ignored (the row of the same name without it matched, a name that
//!   leaves the test build passed the guard when no test read it). The reader is token-based now.

use super::qa_f1a::{surface_rows, whole_root};
use super::*;

/// Every layout a re-export can take, in one text: the reader must give exactly the rows below.
#[test]
fn qa_the_surface_reader_is_not_blinded_by_the_layout_of_a_statement() {
    let text = "\
pub(crate) use a::{b::{C, D}, E};
pub(crate)
use
    f::G;
pub(crate) use h::I; pub(crate) use j::K;
pub ( crate ) use l::M;
#[cfg(not(test))] pub(crate) use n::O;
#[cfg(test)]
// a comment between the attribute and the line
#[allow(unused_imports)]
pub(crate) use p::Q;
pub(crate) use r::{
    S,
    T,
};
pub(crate)use u::V;
#[cfg(test)] #[cfg(unix)] pub(crate) use w::X;
pub(crate) use y::{self, Z};
pub(crate) use aa::{
    bb::{
        CC,
        dd::EE,
    },
    FF as GG,
};
use private::Hidden;
#[cfg(test)]
mod some_tests;
pub(crate) use after::TheTestModule;
";
    let mut expected = vec![
        "pub(crate) a::b::C",
        "pub(crate) a::b::D",
        "pub(crate) a::E",
        "pub(crate) f::G",
        "pub(crate) h::I",
        "pub(crate) j::K",
        "pub(crate) l::M",
        "#[cfg(not(test))] pub(crate) n::O",
        "#[cfg(test)] pub(crate) p::Q",
        "pub(crate) r::S",
        "pub(crate) r::T",
        "pub(crate) u::V",
        "#[cfg(test)] #[cfg(unix)] pub(crate) w::X",
        "pub(crate) y::self",
        "pub(crate) y::Z",
        "pub(crate) aa::bb::CC",
        "pub(crate) aa::bb::dd::EE",
        "pub(crate) aa::FF as GG",
        "pub(crate) after::TheTestModule",
    ];
    expected.sort_unstable();
    assert_eq!(surface_rows(text), expected);
}

/// The root text the guard reads is the whole file: a re-export planted BELOW the first test module (where the corpus's
/// production cut ends) is a row of it.
#[test]
fn qa_the_surface_guard_reads_below_the_first_test_module_of_the_root() {
    let root = whole_root();
    let files = grpc_modes_files();
    let production_len = files[0].production.len();
    assert!(
        root.len() > production_len + 500,
        "the root has a tail of test modules below the production cut ({} of {} bytes)",
        root.len() - production_len,
        root.len()
    );
    let planted = format!("{root}\n#[cfg(test)]\npub(crate) use agent_hub::TunnelGate;\n");
    let rows = surface_rows(&planted);
    assert_eq!(
        rows.len(),
        surface_rows(root).len() + 1,
        "a re-export below the first test module is not seen"
    );
    // the cut itself would have hidden it
    let cut_planted = &planted[..files[0].production.len()];
    assert!(!cut_planted.contains("TunnelGate"));
}

/// Below the first test module the root holds no re-export and no glob (the other two guards that read the root, the
/// glob audit of `qa_g1e` and the shadow guard of `qa_g1c`, read the production text only: this keeps their text complete).
#[test]
fn qa_the_root_below_its_first_test_module_has_no_re_export_and_no_glob() {
    let files = grpc_modes_files();
    let root = &files[0];
    assert_eq!(root.path, "grpc_modes.rs");
    let tail = &root.text[root.production.len()..];
    let blanked = blank_comments_and_literals(tail);
    assert!(
        surface_rows(tail).is_empty(),
        "a re-export below the first test module of the root: {:?}",
        surface_rows(tail)
    );
    assert!(
        !blanked.contains("::*;"),
        "a glob below the first test module of the root (the glob audit reads only the text above it)"
    );
    // every `use` line of the production part sits above the first test module: the part below declares test modules
    // and holds the two seams only
    assert!(
        tail.contains("mod ip_resolution_tests;"),
        "the tail starts at the first test module"
    );
}
