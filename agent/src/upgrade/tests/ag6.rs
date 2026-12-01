//! VEZHA-61 integration item 1: the residual sink of the TL review (N3). The success `CommandResult`
//! of an upgrade command quoted the command's own `target_version` raw on the keyless path; it now
//! goes through `signing::echo` like every other echo of an offered value. No unix-only item here
//! (the Windows job compiles this file).
use crate::upgrade::{signing, upgrade_started_output};

fn is_log_safe(s: &str) -> bool {
    s.chars().all(|c| c == ' ' || c.is_ascii_graphic())
}

#[test]
fn a_hostile_version_is_not_echoed_raw_into_the_success_result() {
    for hostile in [
        "9.9.9\n\u{1b}[31mFORGED LOG LINE",
        "\u{202e}0.9.0\r\n",
        "v\0\u{7f}\u{e9}",
        &"v".repeat(5000),
    ] {
        let out = upgrade_started_output(hostile);
        assert!(out.starts_with("Upgrading to "), "{out:?}");
        assert!(is_log_safe(&out), "{out:?}");
        // the prefix, the cap and the ellipsis of `echo` at most (escapes are 6 characters each)
        assert!(out.len() < 13 + 6 * signing::MAX_ECHO_CHARS + 3, "{out:?}");
    }
    // an ordinary version reads as before
    assert_eq!(
        upgrade_started_output("0.9.0-rc.1"),
        "Upgrading to 0.9.0-rc.1"
    );
}

#[test]
fn the_command_handler_has_no_raw_version_echo_left() {
    // Source pin: the success text of `UpgradeAgent` is built by the escaping helper, and no other
    // `Upgrading to` text is formatted in the command handler (`adapters/commands/upgrade.rs`, where
    // the dispatch of `grpc/stream.rs` moved in VEZHA-208 S0), in `grpc/stream.rs` or in `upgrade.rs`.
    let stream = include_str!("../../grpc/stream.rs");
    let handler = include_str!("../../adapters/commands/upgrade.rs");
    assert!(
        handler.contains("crate::upgrade::upgrade_started_output(&ver)"),
        "the UpgradeAgent success result must use upgrade_started_output"
    );
    assert!(
        !handler.contains("Upgrading to"),
        "adapters/commands/upgrade.rs formats a raw `Upgrading to` text"
    );
    assert!(
        !stream.contains("Upgrading to"),
        "grpc/stream.rs formats a raw `Upgrading to` text"
    );
    let upgrade = include_str!("../../upgrade.rs");
    assert_eq!(
        upgrade.matches("\"Upgrading to {}\"").count(),
        1,
        "`Upgrading to` is formatted exactly once, in upgrade_started_output"
    );
    // the redirect target of a server reply is escaped before it is quoted
    assert!(
        upgrade.contains("let to = signing::echo(to, 256);"),
        "the Location of a refused redirect must be escaped"
    );
}
