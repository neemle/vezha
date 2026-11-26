//! VEZHA-61 integration item 2: what SECURITY.md says about updates is what the merged tree does.
//! The file is read at run time from the repository (it is not part of the agent crate, so a build
//! from the agent directory alone must not fail: the test then has nothing to read and returns).
//! No unix-only item (the Windows job compiles this file).
use crate::upgrade::signing;
use std::path::Path;

fn security_md() -> Option<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("ci")
        .join("public-export")
        .join("repo-files")
        .join("SECURITY.md");
    // A checkout on Windows may carry CRLF: compare on LF.
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.replace("\r\n", "\n"))
}

/// The paragraph says "no release embeds an update key set" and "an unsigned download can be plain
/// http://", which is true while the shipped build has no key set and `download_stream` takes
/// `http` and `https`. The first assertion fails the day a build (the test build is the shipped
/// configuration) embeds a key set: SECURITY.md must then change in the same commit.
#[test]
fn security_md_describes_the_update_policy_of_the_merged_code() {
    assert!(
        signing::EMBEDDED_KEYS.trim().is_empty(),
        "this build embeds an update key set: SECURITY.md, section Updates, says that no release does"
    );
    let Some(text) = security_md() else {
        eprintln!("ag6_docs: SECURITY.md not found next to the agent, nothing to check");
        return;
    };
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    for needle in [
        "Today no release embeds an update key set",
        "an unsigned download can be plain `http://`",
        "accepts signed updates only, with no unsigned fallback",
        "any download address that is not `https://`",
        "A revocation list only protects the agents that install a build carrying it",
    ] {
        assert!(flat.contains(needle), "SECURITY.md lost: {needle}");
    }
    // The statements the merged code contradicts or that Q6 replaced.
    for stale in [
        "is what turns on the requirement for `https://`",
        "a transition release that accepts both forms",
        "the key is empty in current builds",
    ] {
        assert!(!flat.contains(stale), "SECURITY.md still says: {stale}");
    }
}
