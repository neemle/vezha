//! VEZHA-26 QA (r26-win-verify-qa): pins of the two `cfg!(test)` guards the native Windows verification
//! put into production files. They keep a unit test on Windows away from the real machine:
//!
//! * `HostGuard::acquire()` (rdp_host.rs) returns `Err` under `cfg!(test)`, so a test that reaches the
//!   RDP bridge (`idle_tests` sends a real `rdp_login`) cannot flip `fDenyTSConnections`, start
//!   TermService or open a loopback login on the machine that runs the tests;
//! * `VncManager::run_capture` (mod.rs) returns under `cfg!(all(test, windows))`, so a test never
//!   starts the live GDI grabber (it hangs the runtime and reads the real screen).
//!
//! The first body is `cfg(windows)` and the second ends in a Windows-only loop, so on Linux no test can
//! run them, and on Windows a test that DROPPED a guard would be the very test that changes the machine
//! (it must never be run to find out). The guards are therefore pinned by their TEXT, which runs
//! everywhere and cannot touch anything: a deleted, inverted, emptied or reordered guard turns this red
//! on the Linux job, before a Windows run could be hurt by it.

/// The text of a source file with LF line ends (a Windows checkout with core.autocrlf has CRLF).
fn lf(text: &str) -> String {
    text.replace("\r\n", "\n")
}

/// The body of the method that starts with `signature`: up to the first line that is exactly a closing
/// brace at the 4-space indent of an `impl` method.
fn method_body<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).unwrap_or_else(|| {
        panic!("`{signature}` is gone: the guard it carried has to be pinned again")
    });
    let rest = &source[start..];
    let end = rest
        .find("\n    }\n")
        .unwrap_or_else(|| panic!("the end of `{signature}` was not found"));
    &rest[..end]
}

/// The guard `condition` of a method body, as (offset of the guard, the block it opens): the block ends
/// at the first closing brace at the 8-space indent.
fn guard_block<'a>(body: &'a str, condition: &str) -> (usize, &'a str) {
    let at = body
        .find(condition)
        .unwrap_or_else(|| panic!("the guard `{condition}` is gone"));
    let rest = &body[at..];
    let end = rest
        .find("\n        }\n")
        .unwrap_or_else(|| panic!("the block of `{condition}` was not found"));
    (at, &rest[..end])
}

#[test]
fn the_real_host_guard_refuses_under_test_before_it_names_the_real_host() {
    let source = lf(include_str!("rdp_host.rs"));
    let body = method_body(
        &source,
        "pub async fn acquire() -> Result<HostGuard, String> {",
    );
    let (at, block) = guard_block(body, "if cfg!(test) {");
    assert!(
        block.contains("return Err("),
        "the guard must return the error: {block}"
    );
    let real = body
        .find("WindowsHost(RealSystem)")
        .expect("acquire() no longer builds the real host");
    assert!(
        at < real,
        "the cfg!(test) refusal must come BEFORE the real host is built (guard {at}, host {real})"
    );
    // and it is the ONLY way to the real machine: nothing else in the file builds the real host
    assert_eq!(
        source.matches("WindowsHost(RealSystem)").count(),
        1,
        "a second route to the real host would bypass the guard of acquire()"
    );
}

#[test]
fn the_legacy_capture_is_not_started_by_a_windows_unit_test() {
    let source = lf(include_str!("mod.rs"));
    let body = method_body(
        &source,
        "fn run_capture(&self, sid: String, quality: u8, fps: u32, capture_cancel: CancellationToken) {",
    );
    let (at, block) = guard_block(body, "if cfg!(all(test, windows)) {");
    assert!(block.contains("return;"), "the guard must return: {block}");
    let spawn = body
        .find("tokio::spawn(")
        .expect("run_capture no longer spawns the capture loop");
    assert!(
        at < spawn,
        "the test guard must come BEFORE the capture loop is spawned (guard {at}, spawn {spawn})"
    );
    // the capture loop is started from this one place only
    assert_eq!(
        source.matches("capture::capture_loop(").count(),
        1,
        "a second start of the capture loop would bypass the guard of run_capture"
    );
}

/// Windows only: what the first guard does to a login that reaches the bridge in a unit test, through
/// the real `VncManager` (the shape `idle_tests` sends with `rdp_login`). The login is refused at the
/// guard, the viewer is told so, and the bridge's input route is freed so the next login starts a
/// new bridge (a refusal must not leave the session unable to log in again).
///
/// SAFE only while the guard of `HostGuard::acquire()` is in place; the text pin above is what keeps
/// it there. Never run this test against a tree whose guard is removed: it would reach the real host.
#[cfg(windows)]
mod windows_login {
    use super::super::*;

    #[tokio::test]
    async fn an_rdp_login_in_a_unit_test_is_refused_at_the_guard_and_the_route_is_freed() {
        let (tx, mut rx) = mpsc::channel::<AgentToServer>(64);
        let mgr = VncManager::new(tx);
        mgr.start_session("s", 50, 10).await;
        let login = br#"{"type":"rdp_login","username":"u","password":"p"}"#;
        for round in 0..2 {
            mgr.handle_input("s", login).await;
            let refusal = tokio::time::timeout(Duration::from_secs(20), async {
                loop {
                    let msg = rx.recv().await.expect("the channel stays open");
                    if let Some(agent_to_server::Payload::VncData(v)) = msg.payload {
                        let text = String::from_utf8_lossy(&v.data).into_owned();
                        if text.contains("rdp_error") {
                            return text;
                        }
                    }
                }
            })
            .await
            .unwrap_or_else(|_| panic!("round {round}: no rdp_error within 20 s"));
            assert!(
                refusal.contains("not available in unit tests"),
                "round {round}: {refusal}"
            );
            // the bridge thread clears its route after the error: wait for that (real time: the
            // bridge runs on a thread of its own)
            let mut freed = false;
            for _ in 0..500 {
                let routed = mgr
                    .sessions
                    .read()
                    .await
                    .get("s")
                    .is_some_and(|e| e.rdp_input.is_some());
                if !routed {
                    freed = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(freed, "round {round}: the input route was never freed");
        }
        mgr.stop_all().await;
    }
}
