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

const MAIN_SOURCE: &str = include_str!("main.rs");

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
        assert_eq!(
            text.matches("state.abuse.acquire_stream(auth.user_id)?")
                .count(),
            1,
            "{name}: exactly one permit, taken for `auth.user_id` (the verified user)"
        );
        assert_eq!(
            text.matches("acquire_stream(").count(),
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
            .filter(|line| line.contains("state.abuse.acquire_stream("))
            .count(),
        6,
        "a seventh stream took a permit: add it to STREAM_HANDLERS"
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
fn the_agent_download_is_charged_before_the_file_is_opened_and_every_user_check_charges_the_verified_user()
 {
    let download = function_text("serve_agent_download");
    let charge = download
        .find("state.abuse.charge_download(&headers, Instant::now())")
        .expect("the agent download is charged to the client address");
    let open = download
        .find("agent_download_response(")
        .expect("the file is served");
    assert!(charge < open, "the charge comes BEFORE the file is opened");
    assert!(
        download[charge..open].contains("return refusal.into_response();"),
        "a refused download returns before the file is opened"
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
