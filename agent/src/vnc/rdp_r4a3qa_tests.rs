//! VEZHA-26 R4a-3 QA (F4b): two pins by text that the slice's own pins let through. The session
//! loop cannot be run without an RDP server, so (as in `rdp_r4a3_tests`) its wiring is pinned by
//! the text of the loop, squashed of whitespace so that rustfmt cannot break a pin.
//!
//! * the stamp of the 20 ms tick is the FIRST statement of the tick arm, not a statement inside
//!   `if dirty && ...`: the mutant that stamps only when there is a frame to send passed every
//!   test of the slice (the slice's pin only asked that the arm CONTAINS a stamp), and in
//!   production an idle bridge (a desktop that does not change) would be silenced after 45 s;
//! * a write error or a cancel in the reactivation loop ends the session: the mutant that keeps
//!   going after a failed write passed too (the slice's pin only asked that the write goes
//!   through `until_cancelled`).

/// The production text of this file (the same reading as `rdp_r4a3_tests`: nothing when the
/// source tree is not there, as in a test executable that runs on another machine).
fn session_source() -> Option<String> {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/vnc/rdp.rs"),
    )
    .ok()?
    .replace("\r\n", "\n");
    Some(text.split("#[cfg(test)]\nmod tests").next()?.to_owned())
}

fn squash(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

/// `text` without the lines that are only a comment.
fn without_comments(text: &str) -> String {
    text.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_tick_stamps_before_anything_else_whether_or_not_there_is_a_frame_to_send() {
    let Some(text) = session_source() else { return };
    let body = text
        .split("async fn run_bridge<H>(")
        .nth(1)
        .expect("run_bridge");
    let tick = body
        .split("_ = tick.tick() => {")
        .nth(1)
        .expect("the tick arm")
        .split("Vec::new()")
        .next()
        .unwrap();
    let flat = squash(&without_comments(tick));
    assert!(
        flat.starts_with("progress.stamp();ifdirty&&"),
        "the tick arm must stamp first, unconditionally:\n{tick}"
    );
}

#[test]
fn a_failed_write_or_a_cancel_in_the_reactivation_ends_the_session() {
    let Some(text) = session_source() else { return };
    let body = text
        .split("async fn run_bridge<H>(")
        .nth(1)
        .expect("run_bridge");
    let reactivation = body
        .split("ActiveStageOutput::DeactivateAll => {")
        .nth(1)
        .expect("the DeactivateAll arm")
        .split("ActiveStageOutput::Terminate")
        .next()
        .unwrap();
    let flat = squash(reactivation);
    // the write: anything but `Some(Ok(()))` (a write error and a cancel) ends the session
    assert!(
        flat.contains(
            "&&!matches!(until_cancelled(&cancel,writer.write_all(buf.filled())).await,Some(Ok(())))"
        ),
        "the write of a reactivation step does not end the session on an error or a cancel:\n{reactivation}"
    );
    // ... and says so to the viewer only when it was not a cancel (E-STALL-2, F1), then ends it
    assert!(
        flat.contains("{if!cancel.is_cancelled(){out.status(build_connection_closed()).await;}break'session;}"),
        "{reactivation}"
    );
}
