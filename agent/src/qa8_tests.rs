//! VEZHA-23 agent fix batch, independent QA round (branch `run8-agent-qa`): the endpoint parser
//! and the OTP sources of `enrol.rs` attacked with spellings the dev's matrix does not have, and
//! the private-file writer `tls::write_atomic` attacked with what an existing file system object
//! can do to it (leftover temporary files, links).
//!
//! Tests named `pinned_*` document the behaviour of the code AS IT IS (a finding of
//! `rust-backend/TESTING.md ## VEZHA-23 fix batch (agent) QA (independent)`); fix the code and
//! flip them.

use crate::enrol::{
    check_endpoint, check_endpoints, resolve_otp, OtpSources, OtpVia, Transport, OTP_ENV,
};
use std::io::Cursor;

fn verdict(endpoint: &str, insecure: bool) -> Result<Transport, String> {
    check_endpoint("enrolment endpoint", endpoint, insecure)
}

/// What a spelling must turn out to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    Secure,
    Loopback,
    /// `http://` to a foreign host: refused without the flag (the text names it), accepted with it.
    Plaintext,
    /// Not a URL the agent will use: refused with and without the flag.
    Malformed,
}

fn check_class(endpoint: &str, class: Class) {
    let without = verdict(endpoint, false);
    let with = verdict(endpoint, true);
    match class {
        Class::Secure => {
            assert_eq!(without, Ok(Transport::Secure), "{endpoint:?}");
            assert_eq!(with, Ok(Transport::Secure), "{endpoint:?} (flag)");
        }
        Class::Loopback => {
            assert_eq!(without, Ok(Transport::LoopbackPlaintext), "{endpoint:?}");
            assert_eq!(
                with,
                Ok(Transport::LoopbackPlaintext),
                "{endpoint:?} (flag)"
            );
        }
        Class::Plaintext => {
            let err = without.expect_err(endpoint);
            assert!(err.contains("--insecure-http"), "{endpoint:?}: {err}");
            assert_eq!(with, Ok(Transport::PlaintextByFlag), "{endpoint:?} (flag)");
        }
        Class::Malformed => {
            let e1 = without.expect_err(endpoint);
            let e2 = with.expect_err(endpoint);
            assert!(!e1.contains("it is plain http://"), "{endpoint:?}: {e1}");
            // a refusal never echoes what it refused (it may carry user information)
            for e in [&e1, &e2] {
                if endpoint.len() > 8 {
                    assert!(!e.contains(endpoint), "{endpoint:?} echoed: {e}");
                }
            }
        }
    }
}

/// The weird spellings of the exploratory brief: IDN, ports, trailing dots, look-alike hosts,
/// userinfo behind a bracket, percent-encodings, whitespace, very long values. Every class is the
/// one the parser's contract promises: nothing outside loopback gets plaintext without the flag,
/// nothing malformed gets through with it. Planted failures: see the mutation table of the QA
/// section (E01-E03, E09, E10, E14, E21, E29 are killed by the cases marked `// kills`).
#[test]
fn weird_endpoints_land_in_the_class_the_contract_promises() {
    use Class::*;
    let long_label = "a".repeat(63);
    let host_254 = format!("{long_label}.{long_label}.{long_label}.{}", "b".repeat(63)); // 255 chars
    let host_253 = format!("{long_label}.{long_label}.{long_label}.{}", "b".repeat(61)); // 253 chars
    let cases: Vec<(String, Class)> = vec![
        // secure, odd but valid
        ("https://xn--e1afmkfd.example".into(), Secure), // punycode IDN
        ("https://host:1".into(), Secure),
        ("https://host:65535/".into(), Secure),
        ("https://a-b_c.example:8443/p?q=1&r=2".into(), Secure),
        ("https://[::1]".into(), Secure),
        ("https://localhost.evil.example".into(), Secure),
        ("https://host/a%20b".into(), Secure), // percent in the PATH is not a host trick
        (format!("https://{host_253}"), Secure),
        (format!("https://host/{}", "a".repeat(100_000)), Secure), // path length is not bounded
        // loopback plaintext, odd but valid
        ("http://LocalHost".into(), Loopback),
        ("http://localhost?x=1".into(), Loopback), // kills E10 (? ends the authority)
        ("http://localhost/".into(), Loopback),
        ("http://127.0.0.1:1".into(), Loopback),
        ("http://[::1]:65535/x".into(), Loopback),
        ("hTTp://[::1]".into(), Loopback),
        // plaintext to a foreign host, including every look-alike of the brief
        ("http://localhost.evil.com".into(), Plaintext),
        ("http://127.0.0.1.evil.com".into(), Plaintext),
        ("http://localhost.evil.com:80".into(), Plaintext),
        ("http://127.0.0.1.evil.com:8080/x".into(), Plaintext),
        ("http://localhost6".into(), Plaintext),
        ("http://ip6-localhost".into(), Plaintext),
        ("http://0x7f.0.0.1".into(), Plaintext),
        ("http://2130706433".into(), Plaintext),
        ("http://127.0.0.01".into(), Plaintext),
        ("http://[0:0:0:0:0:0:0:1]".into(), Plaintext), // another spelling of ::1: refused, safe side
        ("http://[::0001]".into(), Plaintext),
        ("http://[::ffff:7f00:1]".into(), Plaintext),
        ("http://[fe80::1]".into(), Plaintext),
        // malformed with or without the flag
        ("http://пример.example".into(), Malformed), // IDN as typed
        ("https://пример.рф".into(), Malformed),
        ("https://münchen.example".into(), Malformed),
        ("http://localhost.".into(), Malformed), // trailing dot
        ("http://localhost.:80".into(), Malformed),
        ("http://127.0.0.1.".into(), Malformed),
        ("https://a..b.example".into(), Malformed), // kills E29 (empty label)
        ("https://.example".into(), Malformed),
        ("http://[::1]@evil.example".into(), Malformed),
        ("http://[::1]:80@evil.example".into(), Malformed),
        ("http://[::1]%25lo".into(), Malformed),
        ("http://[::1%25lo]".into(), Malformed),
        ("http://%5b::1%5d".into(), Malformed),
        ("http://localhost%00".into(), Malformed),
        ("http://localhost%2f@evil.example".into(), Malformed),
        ("http://127.0.0.1%2eevil.example".into(), Malformed),
        ("https://host:%38%30".into(), Malformed),
        ("https://host:+80".into(), Malformed),
        ("https://host:-1".into(), Malformed),
        ("https://host:0x50".into(), Malformed),
        ("https://host:80:90".into(), Malformed),
        ("https://host:065536".into(), Malformed),
        ("https://host:0000080".into(), Malformed), // kills E20 (port length)
        ("http://localhost:0".into(), Malformed),
        ("http://localhost:65536".into(), Malformed),
        ("http://localhost:００８０".into(), Malformed), // full-width digits
        ("https://host#frag".into(), Malformed),
        ("http://localhost#x".into(), Malformed), // kills E09 (a fragment)
        ("https://host/a#b".into(), Malformed),
        ("https://host/a\\b".into(), Malformed), // kills E01 (backslash in the path)
        ("https://host/a\u{0}b".into(), Malformed), // kills E02 (NUL in the path)
        ("https://host/a\u{7}b".into(), Malformed),
        ("https://host/a b".into(), Malformed), // kills E03 (space in the path)
        ("https://host/a\tb".into(), Malformed),
        ("https://host/a\u{a0}b".into(), Malformed), // no-break space
        ("https://host/a\u{2028}b".into(), Malformed), // line separator
        ("https://host?a b".into(), Malformed),
        (" http://localhost".into(), Malformed),
        ("http://localhost ".into(), Malformed),
        ("http://\tlocalhost".into(), Malformed),
        ("http://local\u{a0}host".into(), Malformed),
        ("http://localhost\r\nHost: evil".into(), Malformed),
        (format!("https://{host_254}"), Malformed), // kills E14 (host length)
        (format!("https://{}.example", "a".repeat(64)), Malformed), // a 64-char label (kills E15)
        (format!("https://{}", "a".repeat(100_000)), Malformed), // very long host
        ("".into(), Malformed),
        ("localhost".into(), Malformed),
        ("localhost:50051".into(), Malformed),
        ("//localhost".into(), Malformed),
        ("https:/host".into(), Malformed),
        ("https:host".into(), Malformed),
        ("https:////host".into(), Malformed),
        ("https:///host".into(), Malformed),
        ("http:\\\\localhost".into(), Malformed),
        ("ftp://localhost".into(), Malformed),
        ("ws://localhost".into(), Malformed),
        ("wss://localhost".into(), Malformed),
        ("file:///etc/passwd".into(), Malformed),
        ("javascript:alert(1)".into(), Malformed),
        ("https+unix://x".into(), Malformed),
        ("httpss://host".into(), Malformed),
        ("xhttp://localhost".into(), Malformed),
    ];
    for (endpoint, class) in &cases {
        check_class(endpoint, *class);
    }
}

/// The two endpoints together: the verdict list follows the order, an empty ingress is skipped,
/// and a bad ingress refuses even when the enrolment endpoint is fine.
#[test]
fn a_bad_ingress_refuses_even_with_a_good_enrolment_endpoint() {
    assert_eq!(
        check_endpoints("https://e.example", "", false),
        Ok(vec![Transport::Secure])
    );
    assert_eq!(
        check_endpoints("https://e.example", "http://localhost:1", false),
        Ok(vec![Transport::Secure, Transport::LoopbackPlaintext])
    );
    let err = check_endpoints("https://e.example", "http://i.example", false).unwrap_err();
    assert!(
        err.contains("ingress endpoint") && err.contains("--insecure-http"),
        "{err}"
    );
    let err = check_endpoints("https://e.example", "http://u@i.example", true).unwrap_err();
    assert!(err.contains("ingress endpoint"), "{err}");
    assert!(!err.contains("u@i"), "{err}");
}

fn from_stdin(text: &[u8]) -> Result<(String, OtpVia), String> {
    let sources = OtpSources {
        stdin: true,
        ..Default::default()
    };
    resolve_otp(&sources, &mut Cursor::new(text.to_vec()))
        .map(|(o, via)| (o.expose().to_string(), via))
}

fn from_env(v: &str) -> Result<(String, OtpVia), String> {
    let sources = OtpSources {
        env: Some(v.to_string()),
        ..Default::default()
    };
    resolve_otp(&sources, &mut Cursor::new(Vec::new()))
        .map(|(o, via)| (o.expose().to_string(), via))
}

fn from_flag(v: &str) -> Result<(String, OtpVia), String> {
    let sources = OtpSources {
        flag: Some(v),
        ..Default::default()
    };
    resolve_otp(&sources, &mut Cursor::new(Vec::new()))
        .map(|(o, via)| (o.expose().to_string(), via))
}

/// CRLF, trailing spaces, a missing final newline, a NUL, an inner space, an empty first line,
/// invalid UTF-8, no input at all, and an endless line without a newline: stdin.
#[test]
fn otp_edge_cases_from_stdin() {
    // accepted, trimmed
    for (input, want) in [
        (&b"123456\n"[..], "123456"),
        (b"123456\r\n", "123456"),
        (b"123456", "123456"),
        (b"  123456 \t\r\n", "123456"),
        (b"123456\nsecond line is never read\n", "123456"),
        (b"123456\r\nsecond\r\n", "123456"),
    ] {
        assert_eq!(
            from_stdin(input),
            Ok((want.to_string(), OtpVia::Stdin)),
            "{input:?}"
        );
    }
    // refused, and the text never carries the input
    for input in [
        &b"123\x00456\n"[..],
        b"123456\0\n",
        b"12 3456\n",
        b"12\t3456\n",
        b"\n123456\n", // the first line is the OTP: an empty first line is empty
        b"\r\n123456\r\n",
        b"",
        b"   \n",
        b"\xff\xfe123456\n", // invalid UTF-8 is an error, not a panic
        b"12\x1b[2J3456\n",  // an escape sequence
    ] {
        let err = from_stdin(input).expect_err(&format!("{input:?}"));
        assert!(!err.contains("123456"), "{err}");
    }
    // the limit is 128 bytes, at the boundary and beyond
    let ok = "9".repeat(128);
    assert_eq!(
        from_stdin(format!("{ok}\n").as_bytes()),
        Ok((ok.clone(), OtpVia::Stdin))
    );
    assert_eq!(from_stdin(ok.as_bytes()), Ok((ok.clone(), OtpVia::Stdin)));
    let too_long = "9".repeat(129);
    assert!(from_stdin(format!("{too_long}\n").as_bytes()).is_err());
    assert!(from_stdin(too_long.as_bytes()).is_err());
    // an endless line is bounded by the read, not read to the end (the cursor holds 10 MB)
    let endless = vec![b'7'; 10 * 1024 * 1024];
    assert!(from_stdin(&endless).is_err());
}

/// The environment variable and the deprecated flag: the same cleaning rules.
#[test]
fn otp_edge_cases_from_the_environment_and_the_flag() {
    assert_eq!(
        from_env("123456\r\n"),
        Ok(("123456".to_string(), OtpVia::Env))
    );
    assert_eq!(
        from_env(" 123456 "),
        Ok(("123456".to_string(), OtpVia::Env))
    );
    for bad in [
        "",
        "   ",
        "\n",
        "12 34",
        "12\n34",
        "12\u{0}34",
        &"1".repeat(129),
    ] {
        assert!(from_env(bad).is_err(), "{bad:?}");
    }
    // an empty or blank variable is "no OTP given", not "an empty OTP"
    let err = from_env("  ").unwrap_err();
    assert!(err.contains(OTP_ENV), "{err}");
    assert_eq!(
        from_flag("123456"),
        Ok(("123456".to_string(), OtpVia::Flag))
    );
    for bad in ["", " ", "1 2", "1\n2", "1\u{0}2", &"1".repeat(129)] {
        assert!(from_flag(bad).is_err(), "{bad:?}");
    }
    // an explicit empty source does not fall back to the environment
    let sources = OtpSources {
        flag: Some(""),
        env: Some("123456".to_string()),
        ..Default::default()
    };
    assert!(resolve_otp(&sources, &mut Cursor::new(Vec::new())).is_err());
}

/// FLIPPED (VEZHA-23 QA-fix batch 2, F8; it pinned the defect before): the OTP is printable ASCII.
/// A byte-order mark (what Windows Notepad puts at the start of a UTF-8 file), a zero-width space,
/// a joiner, a left-to-right mark, non-ASCII digits and any other non-ASCII character are refused
/// with a message that says what is wrong (and never echoes the code), from every source.
#[test]
fn a_bom_or_a_zero_width_or_any_non_ascii_character_in_the_otp_is_refused_with_a_clear_message() {
    for bad in [
        "\u{feff}123456",
        "123456\u{feff}",
        "123\u{feff}456",
        "123\u{200b}456",
        "123\u{200c}456",
        "123\u{200d}456",
        "123\u{2060}456",
        "123\u{200e}456",
        "123\u{202e}456",
        "\u{ad}123456",
        "١٢٣٤٥٦",
        "12345é",
        "１２３４５６",
        "123456\u{1f600}",
    ] {
        let err = from_stdin(format!("{bad}\n").as_bytes()).expect_err(bad);
        assert!(err.contains("not printable ASCII"), "{bad:?}: {err}");
        assert!(err.contains("byte-order mark"), "{err}");
        assert!(
            !err.contains("123456"),
            "the refusal never echoes the code: {err}"
        );
        assert!(from_env(bad).is_err(), "env {bad:?}");
    }
    // whitespace of every kind and control characters keep their own message
    for bad in [
        "123\u{a0}456",
        "123 456",
        "123\t456",
        "123\u{0}456",
        "123\u{85}456",
    ] {
        let err = from_stdin(format!("{bad}\n").as_bytes()).expect_err(bad);
        assert!(err.contains("whitespace or a control character"), "{err}");
    }
    // printable ASCII, punctuation included, is fine
    for good in ["123456", "AbC-12_34", "a.b/c+d=e~!"] {
        assert_eq!(from_stdin(format!("{good}\n").as_bytes()).unwrap().0, good);
    }
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::Path;

    fn from_file(path: &Path) -> Result<(String, OtpVia), String> {
        let sources = OtpSources {
            file: Some(path),
            ..Default::default()
        };
        resolve_otp(&sources, &mut Cursor::new(Vec::new()))
            .map(|(o, via)| (o.expose().to_string(), via))
    }

    fn file_with(dir: &Path, name: &str, mode: u32, bytes: &[u8]) -> std::path::PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, bytes).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    /// The OTP file: CRLF, a second line, the 128-byte boundary, NUL, invalid UTF-8, an empty first
    /// line. (`the first line only` kills O15; the boundary kills O04.)
    #[test]
    fn otp_edge_cases_from_a_file() {
        let dir = tempfile::tempdir().unwrap();
        for (bytes, want) in [
            (&b"123456\n"[..], "123456"),
            (b"123456\r\n", "123456"),
            (b"123456", "123456"),
            (b" 123456 \n", "123456"),
            (b"123456\nthe second line is ignored\n", "123456"),
            (b"123456\r\n\r\ngarbage", "123456"),
        ] {
            let p = file_with(dir.path(), "otp", 0o600, bytes);
            assert_eq!(
                from_file(&p),
                Ok((want.to_string(), OtpVia::File)),
                "{bytes:?}"
            );
        }
        for bytes in [
            &b""[..],
            b"\n123456\n",
            b"12 34\n",
            b"123\x00456\n",
            b"\xff\xfe1\n",
        ] {
            let p = file_with(dir.path(), "otp", 0o600, bytes);
            assert!(from_file(&p).is_err(), "{bytes:?}");
        }
        let ok = "5".repeat(128);
        let p = file_with(dir.path(), "otp", 0o600, ok.as_bytes());
        assert_eq!(from_file(&p), Ok((ok.clone(), OtpVia::File)));
        let p = file_with(dir.path(), "otp", 0o600, "5".repeat(129).as_bytes());
        assert!(from_file(&p).is_err());
        // a huge file is bounded by the read
        let p = file_with(dir.path(), "otp", 0o600, &vec![b'5'; 5 * 1024 * 1024]);
        assert!(from_file(&p).is_err());
    }

    /// A character device, a directory and a missing path are not OTP files; a symlink is judged by
    /// its target (a 0600 target behind a 0777 link is fine, a 0644 target behind a link is not).
    #[test]
    fn not_a_regular_file_and_the_symlink_rules() {
        let dir = tempfile::tempdir().unwrap();
        assert!(from_file(Path::new("/dev/null"))
            .unwrap_err()
            .contains("not a regular file"));
        assert!(from_file(dir.path()).is_err());
        assert!(from_file(&dir.path().join("missing")).is_err());
        let good = file_with(dir.path(), "good", 0o600, b"123456\n");
        let loose = file_with(dir.path(), "loose", 0o644, b"123456\n");
        let link_good = dir.path().join("link_good");
        let link_loose = dir.path().join("link_loose");
        symlink(&good, &link_good).unwrap();
        symlink(&loose, &link_loose).unwrap();
        assert_eq!(
            from_file(&link_good),
            Ok(("123456".to_string(), OtpVia::File))
        );
        assert!(from_file(&link_loose).unwrap_err().contains("mode"));
        // a dangling link
        let dangling = dir.path().join("dangling");
        symlink(dir.path().join("nowhere"), &dangling).unwrap();
        assert!(from_file(&dangling).is_err());
        // the refusal never repeats the code
        let err = from_file(&link_loose).unwrap_err();
        assert!(!err.contains("123456"), "{err}");
    }

    /// A file owned by another user is refused even at mode 0600 (kills O13). Needs root to create
    /// it (chown); skipped for any other user (a non-root runner cannot make such a file either).
    #[test]
    fn a_file_owned_by_another_user_is_refused() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipped: not root, cannot chown");
            return;
        }
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        // the directory must be traversable by the "other" user only for realism; root reads anyway
        let p = file_with(dir.path(), "otp", 0o600, b"123456\n");
        let c = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::chown(c.as_ptr(), 12345, 12345) }, 0);
        let err = from_file(&p).unwrap_err();
        assert!(err.contains("another user"), "{err}");
        // and a 0400 file owned by us is fine (the mode check is "no group or other bit")
        let q = file_with(dir.path(), "otp400", 0o400, b"123456\n");
        assert_eq!(from_file(&q), Ok(("123456".to_string(), OtpVia::File)));
    }

    /// F8 from a file: a file saved by Windows Notepad starts with a UTF-8 byte-order mark; it is
    /// refused with the clear message (and a file of plain ASCII, with CRLF line ends, is fine).
    #[test]
    fn a_bom_at_the_start_of_an_otp_file_is_refused_with_a_clear_message() {
        let dir = tempfile::tempdir().unwrap();
        let p = file_with(dir.path(), "otp-bom", 0o600, b"\xef\xbb\xbf123456\r\n");
        let err = from_file(&p).unwrap_err();
        assert!(err.contains("not printable ASCII"), "{err}");
        assert!(err.contains("byte-order mark"), "{err}");
        assert!(!err.contains("123456"), "{err}");
        let ok = file_with(dir.path(), "otp-ascii", 0o600, b"123456\r\n");
        assert_eq!(from_file(&ok), Ok(("123456".to_string(), OtpVia::File)));
        // a UTF-16 file (two bytes per character, a BOM first) is not an OTP either
        let utf16 = file_with(dir.path(), "otp-utf16", 0o600, b"\xff\xfe1\x002\x003\x00");
        assert!(from_file(&utf16).is_err());
    }

    // ------------------------------------------------------------------------------------
    // tls::write_atomic against what a file system object can do to it
    // ------------------------------------------------------------------------------------

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    fn tmp_of(p: &Path) -> std::path::PathBuf {
        crate::tls::temp_sibling(p)
    }

    /// A leftover temporary file from a crash (here: world-writable, longer than the new content)
    /// is neither kept as it was nor allowed to leak its tail: the target ends up 0600 with exactly
    /// the new bytes, and the temporary name is gone. Kills T02 (leftover mode not tightened) and
    /// T04 (no truncate).
    #[test]
    fn a_leftover_temporary_file_is_tightened_truncated_and_renamed() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("agent.toml");
        let tmp = tmp_of(&target);
        std::fs::write(&tmp, "OLD-LEFTOVER-CONTENT-THAT-IS-LONGER-THAN-THE-NEW-ONE").unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o666)).unwrap();
        std::fs::write(&target, "previous").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        crate::tls::write_atomic(&target, b"new").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        assert_eq!(mode(&target), 0o600);
        assert!(!tmp.exists(), "the temporary file was renamed away");
        let names: Vec<_> = std::fs::read_dir(dir.path()).unwrap().flatten().collect();
        assert_eq!(names.len(), 1);
    }

    /// A hard link to the TARGET is not written through: the other name keeps the old content (and
    /// its old, possibly loose, mode); the target is a new file. (rename replaces the name.)
    #[test]
    fn a_hard_link_to_the_target_is_not_written_through() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("snapshot.tsv.gz");
        let other = dir.path().join("other-name");
        std::fs::write(&target, "old").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::hard_link(&target, &other).unwrap();
        crate::tls::write_atomic(&target, b"new secret").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new secret");
        assert_eq!(mode(&target), 0o600);
        assert_eq!(
            std::fs::read(&other).unwrap(),
            b"old",
            "the old inode kept its content"
        );
        assert_eq!(mode(&other), 0o644);
    }

    /// A symlink AT the target name is replaced, not followed: the file it pointed to is not
    /// touched.
    #[test]
    fn a_symlink_at_the_target_name_is_replaced_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "victim content").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
        let target = dir.path().join("agent.toml");
        symlink(&victim, &target).unwrap();
        crate::tls::write_atomic(&target, b"new").unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"victim content");
        assert_eq!(mode(&victim), 0o644);
        assert!(!std::fs::symlink_metadata(&target)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
    }

    /// FLIPPED (VEZHA-23 QA-fix batch 2, F4; it pinned the defect before): a symlink planted at
    /// `<target>.tmp` is NOT followed: it is unlinked (never its target), the temporary file is
    /// created exclusively, and the victim keeps its content and its mode.
    #[test]
    fn a_symlink_at_the_temporary_name_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "victim content that is long").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
        let target = dir.path().join("agent.toml");
        symlink(&victim, tmp_of(&target)).unwrap();
        crate::tls::write_atomic(&target, b"NEW").unwrap();
        assert_eq!(
            std::fs::read(&victim).unwrap(),
            b"victim content that is long"
        );
        assert_eq!(mode(&victim), 0o644);
        // the target is a regular file with the new content, 0600
        let meta = std::fs::symlink_metadata(&target).unwrap();
        assert!(meta.file_type().is_file(), "not a symlink");
        assert_eq!(std::fs::read(&target).unwrap(), b"NEW");
        assert_eq!(mode(&target), 0o600);
        assert!(!tmp_of(&target).exists());
        // a DANGLING symlink at the temporary name (target not there) creates nothing at its target
        let ghost = dir.path().join("created-through-the-link");
        symlink(&ghost, tmp_of(&target)).unwrap();
        crate::tls::write_atomic(&target, b"NEWER").unwrap();
        assert!(!ghost.exists(), "a dangling link was followed");
        assert_eq!(std::fs::read(&target).unwrap(), b"NEWER");
    }

    /// FLIPPED (F4): a hard link planted at `<target>.tmp` shares nothing with the new file: the
    /// name is unlinked and a new inode is created, so the planted name keeps its old content and
    /// never sees the secret.
    #[test]
    fn a_hard_link_at_the_temporary_name_does_not_share_the_new_content() {
        let dir = tempfile::tempdir().unwrap();
        let attacker_name = dir.path().join("attacker-name");
        std::fs::write(&attacker_name, "").unwrap();
        let target = dir.path().join("identity.secret");
        std::fs::hard_link(&attacker_name, tmp_of(&target)).unwrap();
        crate::tls::write_atomic(&target, b"SECRET").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"SECRET");
        assert_eq!(std::fs::read(&attacker_name).unwrap(), b"");
        assert_eq!(mode(&target), 0o600);
    }

    /// The exclusive open itself refuses whatever turns up at the name between the unlink and the
    /// open (the race of an attacker who can write to the directory): simulated by a directory at
    /// the name (the unlink fails), and by the open call of the writer on an existing symlink (the
    /// same options). Nothing is written through, no byte reaches the victim.
    #[test]
    fn an_object_at_the_temporary_name_that_cannot_be_unlinked_fails_the_write_and_leaves_the_victim(
    ) {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("client.key");
        std::fs::create_dir(tmp_of(&target)).unwrap();
        assert!(crate::tls::write_atomic(&target, b"K").is_err());
        assert!(!target.exists());
        assert!(tmp_of(&target).is_dir(), "the obstacle is still there");
        // the options of the writer, on a symlink that appeared after the unlink
        use std::os::unix::fs::OpenOptionsExt;
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "victim").unwrap();
        let link = dir.path().join("late-link");
        symlink(&victim, &link).unwrap();
        let err = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&link)
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&victim).unwrap(), b"victim");
    }

    /// A failed write (the data cannot be renamed over a directory) leaves no attacker-readable
    /// file with a loose mode and does not touch the old target; a successful one leaves no
    /// temporary file. (The temporary file is 0600 from its first byte either way.)
    #[test]
    fn the_temporary_file_is_exclusive_private_and_gone_after_a_good_write() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("config.json");
        crate::tls::write_atomic(&target, b"one").unwrap();
        crate::tls::write_atomic(&target, b"two").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"two");
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
        // a target that is a directory: the rename fails, the error is returned, the old
        // directory is untouched
        let dir_target = dir.path().join("a-directory");
        std::fs::create_dir(&dir_target).unwrap();
        std::fs::write(dir_target.join("keep"), "x").unwrap();
        assert!(crate::tls::write_atomic(&dir_target, b"nope").is_err());
        assert!(dir_target.join("keep").exists());
    }
}
