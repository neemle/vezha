//! Run 8 QA of the VEZHA-22 fix batch (plain tier): a source tripwire for the abuse limits at the
//! handlers, the part the dev's unit tests of `abuse_limits` cannot see.
//!
//! `acquire_stream`, `charge_download` and `charge_user` are tested in isolation, and the router
//! layer is tested through the real stack; but nothing in the plain tier fails when ONE of the six
//! streaming handlers takes its permit for a made-up key, takes none, or drops it at once
//! (mutants M36 to M43 of the run-8 QA survived the dev's plain tests). The database-tier test
//! `qa_run8_be_permit` runs five of the routes for real; this one reads the six handlers.
//!
//! Like `security_review_qa22_tests` this is a tripwire over the TEXT of `main.rs` (whole-line
//! comments are dropped, strings are not parsed): it fails loudly when a handler moves.

const MAIN_SOURCE: &str = crate::source_corpus::MAIN;

/// The top-level `fn name` of `source`, from its `fn` to its closing brace at column 0.
fn function_text(name: &str) -> String {
    for prefix in ["\nasync fn ", "\nfn "] {
        let head = format!("{prefix}{name}");
        let mut from = 0;
        while let Some(found) = MAIN_SOURCE[from..].find(&head) {
            let at = from + found;
            if matches!(
                MAIN_SOURCE.as_bytes().get(at + head.len()),
                Some(b'(') | Some(b'<')
            ) {
                let end = MAIN_SOURCE[at + 1..]
                    .find("\n}\n")
                    .map_or(MAIN_SOURCE.len(), |e| at + 1 + e + 3);
                return MAIN_SOURCE[at + 1..end]
                    .lines()
                    .filter(|line| !line.trim_start().starts_with("//"))
                    .collect::<Vec<_>>()
                    .join("\n");
            }
            from = at + head.len();
        }
    }
    panic!("{name}: the handler's source was not found in main.rs (moved? point this test at it)");
}

const STREAM_HANDLERS: [(&str, bool); 6] = [
    // (handler, ends in an SSE response that carries the permit in `hold_permit`)
    ("stream_admin_dashboard", false),
    ("ws_terminal", false),
    ("ws_vnc", false),
    ("ws_docker_exec", false),
    ("stream_live_telemetry", true),
    ("stream_historical_metrics", true),
];

#[test]
fn each_of_the_six_streaming_handlers_takes_one_permit_for_the_verified_user_and_keeps_it() {
    for (name, sse) in STREAM_HANDLERS {
        let text = function_text(name);
        // (VEZHA-22 fix batch 2: the dashboard has its own counter, `acquire_dashboard`)
        let take = if name == "stream_admin_dashboard" {
            "acquire_dashboard"
        } else {
            "acquire_stream"
        };
        assert_eq!(
            text.matches(&format!("state.abuse.{take}(auth.user_id)?"))
                .count(),
            1,
            "{name}: exactly one permit, taken for `auth.user_id` (the verified user)"
        );
        assert_eq!(
            text.matches("acquire_stream(").count() + text.matches("acquire_dashboard(").count(),
            1,
            "{name}: no other permit call"
        );
        if sse {
            assert!(
                text.contains("hold_permit(") && text.contains("stream_permit)"),
                "{name}: the SSE response must carry the permit in `hold_permit(.., stream_permit)`"
            );
        } else {
            assert!(
                text.contains("let _stream_permit = stream_permit;"),
                "{name}: the upgrade closure must own the permit (`let _stream_permit = stream_permit;`, \
                 a named binding: `let _ =` would release it at once)"
            );
        }
    }
    // and no seventh route takes one that the audit above does not know
    assert_eq!(
        MAIN_SOURCE
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .filter(|line| {
                line.contains("state.abuse.acquire_stream(")
                    || line.contains("state.abuse.acquire_dashboard(")
            })
            .count(),
        6,
        "a seventh stream took a permit: add it to STREAM_HANDLERS"
    );
}

/// VEZHA-22 fix batch 2 (finding 3): the three remote-control handlers keep their socket outside
/// the session future, say WHY the watchdog ended (`SessionEnd`), tell the browser with the close
/// frame when the maximum age ended it, and mark the close row. The end-to-end behaviour of the
/// relay and the frame is `abuse_limits_tests`; this pins that each handler is wired to it.
#[test]
fn the_three_remote_control_handlers_tell_the_browser_and_mark_the_row_when_the_age_ended_it() {
    for name in ["ws_terminal", "ws_vnc", "ws_docker_exec"] {
        let text = function_text(name);
        assert!(
            text.contains("move |mut socket|"),
            "{name}: the upgrade closure must own the socket (`mut socket`) so it can write after the session"
        );
        assert!(
            text.contains("&mut socket"),
            "{name}: the session borrows the socket (`&mut socket`), it is not moved into the session"
        );
        assert!(
            text.contains("let ended = run_ws_with_session_watchdog("),
            "{name}: the verdict of the watchdog must be kept"
        );
        assert!(
            text.contains("ended == abuse_limits::SessionEnd::MaxAge")
                && text.contains("abuse_limits::tell_browser_max_age(&mut socket).await"),
            "{name}: a session ended at its maximum age must be told so with the close frame"
        );
        assert!(
            text.contains("abuse_limits::with_end_reason("),
            "{name}: the close row must say `ended_by`"
        );
    }
}

/// VEZHA-22 fix batch 2 (finding 6), moved by the TL notes (finding 3): the identity-provider answer
/// is the minimum interval between two lookups of one user, 10 s (it was 30 s, which let the second
/// session of a user read an answer up to 30 s old and made a revocation take about 90 s). The
/// value in the code and in the module comment agree; nothing says 30 s or 60 s. The tick is 60 s
/// and the cache must be far shorter (`the_identity_provider_lookup_is_bounded...`), so one tick
/// never reads the answer of the one before.
#[test]
fn the_identity_provider_answer_is_reused_for_ten_seconds_as_documented() {
    use crate::idp_standing::ACCOUNT_TTL;
    assert_eq!(ACCOUNT_TTL, std::time::Duration::from_secs(10));
    let module = include_str!("idp_standing.rs");
    assert!(
        module.contains("[`ACCOUNT_TTL`] (10 s: the MINIMUM INTERVAL between two"),
        "the module comment must say 10 s"
    );
    assert!(
        !module.contains("[`ACCOUNT_TTL`] (30 s"),
        "the old 30 s is still in the module comment"
    );
    assert_eq!(
        crate::WS_REAUTH_INTERVAL,
        std::time::Duration::from_secs(60)
    );
}

/// The identity-provider lookup is bounded by an 8 s timeout and its answers are cached for less
/// than one tick. Nothing pinned the numbers: with a timeout of a day (mutant M24 of the run-8 QA)
/// every plain test stayed green, yet a Keycloak that accepts the connection and never answers
/// would then hold the watchdog of that session inside the lookup for good, where the maximum age
/// of `WS_MAX_SESSION_SECS` is not polled (it is only awaited in the `select!` at the top of the
/// loop).
#[test]
fn the_identity_provider_lookup_is_bounded_and_its_cache_is_shorter_than_one_tick() {
    use crate::idp_standing::{ACCOUNT_TTL, LOOKUP_TIMEOUT, UNKNOWN_TTL};
    assert!(
        LOOKUP_TIMEOUT <= std::time::Duration::from_secs(30)
            && LOOKUP_TIMEOUT < crate::WS_REAUTH_INTERVAL,
        "a lookup must end well inside one tick: {LOOKUP_TIMEOUT:?}"
    );
    assert!(
        ACCOUNT_TTL < crate::WS_REAUTH_INTERVAL,
        "an answer must not be reused by the next tick: {ACCOUNT_TTL:?}"
    );
    assert!(
        UNKNOWN_TTL <= std::time::Duration::from_secs(10),
        "a no-answer is retried within seconds, not minutes: {UNKNOWN_TTL:?}"
    );
}

#[test]
fn the_agent_download_is_charged_after_the_name_is_found_and_before_it_is_streamed_and_every_user_check_charges_the_verified_user()
 {
    // VEZHA-22 TL notes finding 1: the name is looked up FIRST (a name without a file is a 404 that
    // charges nobody), then the limits are charged, then the file is streamed holding the permit
    let download = function_text("serve_agent_download");
    let locate = download
        .find("locate_agent_download(")
        .expect("the name is looked up");
    let not_found = download
        .find("return StatusCode::NOT_FOUND.into_response();")
        .expect("no file: a 404");
    let charge = download
        .find("state.abuse.charge_download(&headers, Instant::now())")
        .expect("the agent download is charged");
    let stream = download
        .find("stream_agent_download(found, Some(permit))")
        .expect("the file is streamed holding the permit");
    assert!(
        locate < not_found && not_found < charge,
        "the lookup and its 404 come BEFORE any charge"
    );
    assert!(
        charge < stream,
        "the charge comes before the file is streamed"
    );
    assert!(
        download[charge..stream].contains("return refusal.into_response()"),
        "a refused download returns before the file is streamed"
    );

    let auth = function_text("require_user_with");
    let reached = auth
        .find("ensure_oidc_user_for_access_token(")
        .expect("the identity provider vouches for the token");
    let charged = auth
        .find("abuse_limits::charge_user(user.id)?;")
        .expect("the verified user is charged");
    assert!(
        reached < charged,
        "the charge comes AFTER the identity provider vouched for the token (a forged token charges nobody)"
    );
}
