//! VEZHA-25 wave A, the TL review of the FINAL tree: tests of the properties the review checked by
//! construction and that no earlier suite pins. A test named `tl_pinned_*` PINS a defect the review found: it
//! asserts today's behaviour, says in its comment what to flip when the defect is fixed, and keeps the suite
//! green. The others guard a property that holds. The database tier is `#[ignore]` (it needs a disposable
//! Postgres, see TESTING.md); the plain tier needs nothing.

use std::time::Duration;

use axum::http::StatusCode;

use crate::http_harness::{TestRequest, next_client_ip};
use crate::mcp::token::{from_parts, mentions_token};
use crate::mcp_store_tests::World;

/// The deterministic generator of the property tests (the same LCG as the corpus of `token.rs`).
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

const TOKEN_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// The REFERENCE for `mentions_token`, written from the decision text and not from the code: split the text
/// into maximal runs of token characters; a run holds a token when it STARTS with `vzm_` and is not behind a
/// `.` (a JWT segment), or when it ENDS with `vzm_` and the 49 characters that follow (`vzm_` is then
/// exactly 53 characters from the end of the run).
fn reference(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !is_token_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_token_byte(bytes[i]) {
            i += 1;
        }
        let run = &bytes[start..i];
        let behind_a_dot = start > 0 && bytes[start - 1] == b'.';
        if run.starts_with(b"vzm_") && !behind_a_dot {
            return true;
        }
        if run.len() >= 53 && run[run.len() - 53..].starts_with(b"vzm_") {
            return true;
        }
    }
    false
}

/// A random text built from the pieces that make the boundary cases: the prefix, runs of token characters
/// of every length around the 49 of a secret, and the separators a client or a JWT puts between them.
fn random_text(rng: &mut Lcg) -> String {
    let mut text = String::new();
    for _ in 0..(1 + rng.below(8)) {
        match rng.below(10) {
            0..=2 => {
                text.push_str("vzm_");
                for _ in 0..rng.below(60) {
                    text.push(char::from(TOKEN_ALPHABET[rng.below(64)]));
                }
            }
            3..=5 => {
                for _ in 0..rng.below(60) {
                    text.push(char::from(TOKEN_ALPHABET[rng.below(64)]));
                }
            }
            6 => text.push_str(["Bearer ", " ", "\t", "  "][rng.below(4)]),
            7 => text.push_str([".", "..", "="][rng.below(3)]),
            8 => text.push_str(["\"", "'", ",", ";", ":"][rng.below(5)]),
            _ => text.push_str(["\u{e9}", "\u{e0041}", "/", "\n"][rng.below(4)]),
        }
    }
    text
}

/// TL review point 5: `mentions_token` against an independent reference over 80 000 random texts that
/// crowd the boundary cases (a prefix with 0 to 59 characters after it, glued behind other runs, behind a
/// `.`, framed by blanks, quotes and separators). Neither a token that a client framed reaches the
/// identity provider (a false negative) nor does a text that merely holds the prefix inside a run get
/// refused (a false positive) in any case the reference does not name; the test also pins that the corpus
/// is not vacuous (both answers occur often).
#[test]
fn tl_mentions_token_agrees_with_an_independent_reference_over_a_random_corpus() {
    let mut rng = Lcg(0x005E_ED0F_7E57);
    let (mut yes, mut no) = (0u32, 0u32);
    for _ in 0..80_000 {
        let text = random_text(&mut rng);
        let expected = reference(&text);
        assert_eq!(
            mentions_token(&text),
            expected,
            "mentions_token and the reference disagree on {text:?}"
        );
        if expected {
            yes += 1;
        } else {
            no += 1;
        }
    }
    assert!(yes > 5_000 && no > 5_000, "a vacuous corpus: {yes} / {no}");
}

/// TL review point 5, the false-negative side by construction: every way a client frames a token that
/// the repository's clients and the MCP SDKs use is refused for the identity provider, for tokens
/// generated the real way; the ONE framing that is not recognised is text glued to BOTH ends of the
/// token with no separator (a token inside a longer run of token characters), which is the price of never
/// refusing a JWT that holds the prefix inside a segment. That residual is pinned: if a later rule closes
/// it, flip the last assertion.
#[test]
fn tl_every_client_framing_of_a_real_token_is_caught_and_the_one_residual_is_pinned() {
    let mut rng = Lcg(0x00C0_FFEE);
    for _ in 0..3_000 {
        let (mut public, mut secret) = ([0u8; 6], [0u8; 32]);
        for b in public.iter_mut().chain(secret.iter_mut()) {
            *b = rng.next() as u8;
        }
        let token = from_parts(&public, &secret);
        let plain = token.expose();
        for framed in [
            plain.to_string(),
            format!("Bearer {plain}"),
            format!("bearer  {plain}"),
            format!("Bearer\t{plain}"),
            format!("Bearer\u{a0}{plain}"),
            format!("\"{plain}\""),
            format!("'{plain}'"),
            format!("auth_token={plain}"),
            format!("auth_token={plain}; other=1"),
            format!("refresh_token={plain}&client_id=x"),
            format!("{{\"token\":\"{plain}\"}}"),
            format!("x, {plain}"),
            format!("a.b.{plain}"),
            format!("{plain}.sig"),
            format!("{plain}\r\n"),
            format!("-{plain}"),
            format!("_{plain}"),
            format!("é{plain}é"),
            format!("pw!{plain}"),
        ] {
            assert!(mentions_token(&framed), "{framed:?}");
        }
        // the residual: glued to both ends, no separator at all
        assert!(!mentions_token(&format!("a{plain}b")), "residual closed?");
        assert!(!mentions_token(&format!("a.{plain}b")), "residual closed?");
    }
}

/// TL-V25-01 (pinned): the two statements of the audit retention carry the `Mcp` exception as an `OR`
/// inside one `WHERE`, which no partial index `... WHERE left(action, 3) <> 'Mcp'` can serve (measured on
/// PostgreSQL 18 with 1.5 million retained `Mcp` rows: 4.7 s and 1.5 million heap rows read per batch, with
/// and without that index; the split statement of TL-A3-02 takes 9 ms with it). FLIP this test when the
/// retention is split into an ordinary-row statement (`left(action, 3) <> 'Mcp'`) and an `Mcp` one
/// (`left(action, 3) = 'Mcp' AND created_at < NOW() - interval '180 days'`).
#[test]
fn tl_pinned_the_retention_statements_hold_the_mcp_exception_as_an_or() {
    for (name, sql) in [
        ("DELETE_BATCH_SQL", crate::audit_retention::DELETE_BATCH_SQL),
        ("DUE_SQL", crate::audit_retention::DUE_SQL),
    ] {
        assert!(
            sql.contains("(left(action, 3) <> 'Mcp' OR created_at < NOW() - interval '180 days')"),
            "{name} was split: flip this test and the owner note about the partial index"
        );
    }
}

const PING: &str = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;

/// TL-V25-02 (pinned): the brake of QA-3 exempts a token the PROCESS has seen valid, so a token that is
/// minted after the flood began (every token is new to its process, and to each replica) has its FIRST use
/// braked like an unknown credential while the flood lasts. Here the caller's own source is braked (five
/// failures, the budget of the test), the one lookup a second the brake lets through is taken by another
/// unknown credential, and the first call of a freshly minted token is a 429 with `Retry-After`. It heals
/// itself (a second later the same token is served, and from then on it is known and never braked). FLIP the
/// first assertion when a fresh token is admitted whatever the flood does (a bounded lookup that does not
/// share the brake's probes).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tl_pinned_a_flood_from_the_callers_own_source_brakes_the_first_use_of_a_new_token() {
    let world = World::create_with(&[
        ("MCP_ENABLED", "1"),
        ("MCP_INVALID_TOKENS_PER_MIN", "5"),
        ("MCP_BRAKED_LOOKUPS_PER_SEC", "1"),
    ])
    .await;
    let source = next_client_ip();
    let from = |credential: &str| {
        TestRequest::new("POST", "/mcp")
            .bearer(credential)
            .client_ip(&source)
            .json_body(PING)
    };
    for i in 0..5 {
        let answer = world.app.fetch(from(&format!("garbage-{i}"))).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    }
    let mut braked = None;
    for attempt in 0..5 {
        // takes the one lookup of the second, when it is there
        let _ = world
            .app
            .fetch(from(&format!("vzm_{:0>49}", format!("unknown{attempt}"))))
            .await;
        let (fresh, _) = world.mint(&world.admin, &[world.server]).await;
        let answer = world.app.fetch(from(fresh.expose())).await;
        if answer.status == StatusCode::TOO_MANY_REQUESTS {
            braked = Some((fresh, answer));
            break;
        }
    }
    let (fresh, answer) =
        braked.expect("the first use of a new token was never braked: flip this test");
    assert!(answer.header("retry-after").is_some(), "{}", answer.text());
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert_eq!(
        world.app.fetch(from(fresh.expose())).await.status,
        StatusCode::OK,
        "the brake heals: the same token is served a second later"
    );
    // known now: the flood goes on and the token is never braked again
    for i in 0..4 {
        let _ = world.app.fetch(from(&format!("garbage-more-{i}"))).await;
        assert_eq!(
            world.app.fetch(from(fresh.expose())).await.status,
            StatusCode::OK,
            "a known token is braked by the flood"
        );
    }
}
