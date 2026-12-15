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

/// TL-V25-01 (FIXED in the hardening batch; it pinned the `OR` before): the audit retention is TWO statements,
/// the ordinary rows (`left(action, 3) <> 'Mcp'`, the predicate of the owner's optional partial index, which
/// implies it) and the `Mcp` rows (`left(action, 3) = 'Mcp'` with `GREATEST(days, 180)`); `DUE_SQL` has the same
/// two halves. The `OR` of one statement could not be served by any partial index (measured on PostgreSQL 18
/// with 1.5 million retained `Mcp` rows: 4.7 s and 1.5 million heap rows read per batch, with and without the
/// index; the split takes milliseconds with it).
#[test]
fn tl_the_retention_is_two_statements_one_for_the_ordinary_rows_and_one_for_the_mcp_rows() {
    // (VEZHA-29 S-RAW-13: the statements are the typed ones of the store: per class a selection of the oldest due ids and the listing the
    // report counts; the 180 days are `max(days, 180)` of the class, the interval it binds)
    use vezha_adapter_postgres::audit_retention::{doomed_statement, listing_statement};
    use vezha_application::audit_retention::RowClass;
    let ordinary = [
        ("selection", doomed_statement(RowClass::Ordinary, 30, 10)),
        ("listing", listing_statement(RowClass::Ordinary, 30)),
    ];
    let mcp = [
        ("selection", doomed_statement(RowClass::Mcp, 30, 10)),
        ("listing", listing_statement(RowClass::Mcp, 30)),
    ];
    for (name, sql) in ordinary.iter().chain(mcp.iter()) {
        assert!(!sql.contains(" OR "), "{name} holds an OR again: {sql}");
        assert!(
            !sql.contains("180 days"),
            "{name}: the 180 days are the class's interval, not a second cutoff: {sql}"
        );
    }
    // the ordinary statements: the global days and the predicate of the partial index, nothing of the Mcp rule
    for (name, sql) in &ordinary {
        assert!(sql.contains(") != $"), "{name}: {sql}");
        assert!(sql.contains("days: 30"), "{name}: {sql}");
        assert!(!sql.contains("days: 180"), "{name}: {sql}");
    }
    // the Mcp statements: only Mcp rows, never earlier than 180 days and never earlier than the global setting
    for (name, sql) in &mcp {
        assert!(sql.contains(") = $"), "{name}: {sql}");
        assert!(sql.contains("days: 180"), "{name}: {sql}");
        assert!(!sql.contains("!="), "{name}: {sql}");
    }
    assert!(doomed_statement(RowClass::Mcp, 365, 10).contains("days: 365"));
    // the report counts both classes, each with its own predicate and the limit of one past the bound (1,000,001)
    assert!(mcp[1].1.contains("LIMIT $") && ordinary[1].1.contains("LIMIT $"));
    assert!(mcp[1].1.contains("1000001") && ordinary[1].1.contains("1000001"));
    assert_eq!(crate::audit_retention::MCP_RETENTION_DAYS, 180);
}

const PING: &str = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;

/// TL-V25-02 (FIXED in the hardening batch): a token that THIS process minted is marked seen-valid in the
/// in-process set at mint time, so a flood from the caller's own source (the brake has its budget spent, and
/// every unknown credential is held to one lookup a second) cannot brake its first use: every token minted
/// through the API while the flood lasts is served at its first call. (It was pinned as a 429 before: every
/// token is new to the process when it is minted.) The brake is real in the test: an unknown well-formed
/// credential from the same source is answered 429 in the same loop.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tl_a_token_minted_by_this_process_is_not_braked_on_its_first_use_by_a_flood_of_its_own_source()
 {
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
    let owner_bearer = world.app.stub.mint(&world.owner.token_spec());
    let mut unknown_braked = 0;
    for attempt in 0..5 {
        let unknown = world
            .app
            .fetch(from(&format!("vzm_{:0>49}", format!("unknown{attempt}"))))
            .await;
        if unknown.status == StatusCode::TOO_MANY_REQUESTS {
            unknown_braked += 1;
        }
        let minted = world
            .app
            .fetch(
                TestRequest::new(
                    "POST",
                    &format!("/api/clusters/{}/mcp/tokens", world.cluster),
                )
                .bearer_fresh(&owner_bearer)
                .json_body(&format!(
                    r#"{{"name":"flood {attempt}","serverIds":["{}"]}}"#,
                    world.server
                )),
            )
            .await;
        assert_eq!(minted.status, StatusCode::CREATED, "{}", minted.text());
        let plain = minted.json()["token"].as_str().unwrap().to_string();
        let answer = world.app.fetch(from(&plain)).await;
        assert_eq!(
            answer.status,
            StatusCode::OK,
            "the first use of a token minted here was braked by a flood: {}",
            answer.text()
        );
    }
    assert!(
        unknown_braked >= 1,
        "the brake never held an unknown credential: the test did not make a flood"
    );
}

/// TL-V25-02, the residual that is documented (the set is in process): a token minted by ANOTHER replica
/// (here a row inserted straight into the database, which this process never saw) is new to this process, so
/// its first use is braked like an unknown credential while a flood from its own source lasts. Here the
/// caller's own source is braked (five failures, the budget of the test), the one lookup a second the brake
/// lets through is taken by another unknown credential, and the first call of the token is a 429 with
/// `Retry-After`. It heals itself (a second later the same token is served, and from then on it is known and
/// never braked).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tl_residual_a_token_minted_by_another_replica_is_braked_on_its_first_use_by_a_flood() {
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
