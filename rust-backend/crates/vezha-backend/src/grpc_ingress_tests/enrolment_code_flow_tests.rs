//! The 12-character enrolment codes (VEZHA-233) through the real Enrollment server and the real
//! mint routes. Database tier. The format, the normalisation and the statement are tested one
//! level below, in `enrolment_code_tests.rs`; this module shows what an agent and an Admin
//! see:
//!
//! * a code the mint routes made is 12 characters of the alphabet, stored raw (no hyphen, upper
//!   case) in both tables, and is redeemed typed raw, in lower case, grouped `XXXX-XXXX-XXXX`,
//!   spaced or with trailing white space, for a join and for a reconnect;
//! * a new code survives 100 wrong guesses and the right code still redeems (the denial of
//!   VEZHA-165 turned round: five wrong guesses no longer lock a new code);
//! * 24 guesses in flight at once at the edge of the 1000 limit count exactly to 1000 and the
//!   right code is then refused like a wrong one;
//! * a 6-digit code that was stored before the deploy still redeems and still locks at five.

use super::*;
use crate::enrolment_code::{display, is_new_format};

/// A wrong 12-character guess, different for every `n`.
fn wrong_guess(n: usize) -> String {
    format!("{:012X}", n + 1)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_minted_code_is_twelve_characters_stored_raw_in_both_tables_for_both_kinds() {
    let world = World::create().await;
    let main = world.id("c_main");
    let total = world.id("s_total");
    let join = world.http_join_otp("c_main").await;
    assert!(is_new_format(&join), "{join}");
    assert_eq!(join, join.to_ascii_uppercase());
    assert!(
        !join.contains('-'),
        "the route returns the raw code, the grouping is for display"
    );
    for (table, key, subject) in [
        ("cluster_join_otps", "cluster_id", main),
        ("server_reconnect_otps", "server_id", total),
    ] {
        let code = if table == "cluster_join_otps" {
            join.clone()
        } else {
            world.http_reconnect_otp("c_main", total).await
        };
        assert!(is_new_format(&code), "{code}");
        assert_eq!(
            world
                .count(&format!(
                    "SELECT count(*) FROM {table} WHERE {key} = '{subject}' AND otp = '{code}' AND attempts = 0"
                ))
                .await,
            1,
            "{table}: stored raw, no guesses taken"
        );
        let otp_type = if table == "cluster_join_otps" {
            "cluster_join"
        } else {
            "server_reconnect"
        };
        assert_eq!(
            world
                .count(&format!(
                    "SELECT count(*) FROM otps WHERE otp_type = '{otp_type}' AND subject_id = '{subject}' AND otp = '{code}'"
                ))
                .await,
            1,
            "{otp_type}: the unified row mirrors the code (12 characters fit the column)"
        );
    }
    // 40 more: every one of the alphabet, none ever contains a confusable character
    for _ in 0..40 {
        let code = world.http_join_otp("c_main").await;
        assert!(
            is_new_format(&code) && !code.contains(['I', 'L', 'O', 'U']),
            "{code}"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_minted_reconnect_code_redeems_typed_raw_lower_case_grouped_and_spaced() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let total = world.id("s_total");
    type Typed = fn(&str) -> String;
    let forms: [(&str, Typed); 7] = [
        ("raw", |raw| raw.to_string()),
        ("lower case", |raw| raw.to_ascii_lowercase()),
        ("grouped", |raw| display(raw)),
        ("grouped, lower case", |raw| {
            display(raw).to_ascii_lowercase()
        }),
        ("spaced", |raw| display(raw).replace('-', " ")),
        ("white space around", |raw| format!("  {raw}\n")),
        ("grouped with trailing hyphen", |raw| {
            format!("{}-", display(raw))
        }),
    ];
    for (name, typed) in forms {
        let code = world.http_reconnect_otp("c_main", total).await;
        let answer = client
            .reconnect_with_otp(reconnect_request(total, &typed(&code)))
            .await
            .unwrap_or_else(|status| panic!("{name}: {}", status_text(&status)));
        assert!(!answer.bootstrap_token.is_empty(), "{name}");
        // the code is spent by that redeem, in whatever form it was typed
        let again = client
            .reconnect_with_otp(reconnect_request(total, &code))
            .await
            .expect_err("a redeemed code is spent");
        assert_eq!(status_text(&again), RECONNECT_REFUSAL, "{name}");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_minted_join_code_redeems_typed_grouped_in_lower_case_and_raw() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let forms: [fn(&str) -> String; 2] = [
        |raw| display(raw).to_ascii_lowercase(),
        |raw| raw.to_string(),
    ];
    for typed in forms {
        let code = world.http_join_otp("c_main").await;
        let joined = client
            .join_with_otp(join_request(main, &typed(&code)))
            .await
            .expect("the typed code redeems");
        assert!(!joined.server_id.is_empty());
    }
    // a code that differs in one character, or is a look-alike of the right one, is refused
    let code = world.http_join_otp("c_main").await;
    let mut other = code.clone().into_bytes();
    other[11] = if other[11] == b'0' { b'1' } else { b'0' };
    let other = String::from_utf8(other).unwrap();
    assert_ne!(other, code);
    for wrong in [
        other,
        format!("{code}0"),
        code[..11].to_string(),
        String::new(),
        "\u{041E}".repeat(12),
    ] {
        let status = client
            .join_with_otp(join_request(main, &wrong))
            .await
            .expect_err("a wrong code");
        assert_eq!(status_text(&status), JOIN_REFUSAL, "{wrong:?}");
    }
    client
        .join_with_otp(join_request(main, &code))
        .await
        .expect("and the right code is still there");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_new_code_survives_a_hundred_wrong_guesses_and_the_right_code_still_redeems() {
    // VEZHA-165 locked a 6-digit code after five wrong guesses (the old test of that name was
    // flipped); a 60-bit code takes a thousand, so five, fifty and a hundred wrong guesses
    // are not a denial of enrolment
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let total = world.id("s_total");
    let join = world.http_join_otp("c_main").await;
    let reconnect = world.http_reconnect_otp("c_main", total).await;
    for n in 0..100 {
        let status = client
            .join_with_otp(join_request(main, &wrong_guess(n)))
            .await
            .expect_err("a wrong join code");
        assert_eq!(status_text(&status), JOIN_REFUSAL);
        let status = client
            .reconnect_with_otp(reconnect_request(total, &wrong_guess(n)))
            .await
            .expect_err("a wrong reconnect code");
        assert_eq!(status_text(&status), RECONNECT_REFUSAL);
    }
    assert_eq!(world.join_attempts("c_main").await, 100);
    assert_eq!(world.reconnect_attempts("s_total").await, 100);
    let joined = client
        .join_with_otp(join_request(main, &join))
        .await
        .expect("the right join code redeems after 100 wrong guesses");
    assert!(!joined.server_id.is_empty());
    client
        .reconnect_with_otp(reconnect_request(total, &display(&reconnect)))
        .await
        .expect("the right reconnect code redeems after 100 wrong guesses");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn twenty_four_parallel_guesses_at_the_edge_of_a_new_codes_limit_count_exactly_to_a_thousand()
{
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let total = world.id("s_total");
    let join = world.http_join_otp("c_main").await;
    let reconnect = world.http_reconnect_otp("c_main", total).await;
    // 990 taken (set directly: the statement's own count is proved in `enrolment_code_tests`);
    // 24 wrong guesses at once leave room for exactly ten of them
    world
        .exec(&format!(
            "UPDATE cluster_join_otps SET attempts = 990 WHERE cluster_id = '{main}';
             UPDATE server_reconnect_otps SET attempts = 990 WHERE server_id = '{total}';"
        ))
        .await;
    let tasks: Vec<_> = (0..24)
        .map(|n| {
            let (client, guess) = (client.clone(), wrong_guess(n));
            tokio::spawn(async move {
                let join_answer = client.join_with_otp(join_request(main, &guess)).await;
                let reconnect_answer = client
                    .reconnect_with_otp(reconnect_request(total, &guess))
                    .await;
                (join_answer, reconnect_answer)
            })
        })
        .collect();
    for task in tasks {
        let (join_answer, reconnect_answer) = task.await.expect("the guess task");
        assert_eq!(status_text(&join_answer.expect_err("wrong")), JOIN_REFUSAL);
        assert_eq!(
            status_text(&reconnect_answer.expect_err("wrong")),
            RECONNECT_REFUSAL
        );
    }
    assert_eq!(
        world.join_attempts("c_main").await,
        1000,
        "990 + exactly ten of 24"
    );
    assert_eq!(world.reconnect_attempts("s_total").await, 1000);
    let status = client
        .join_with_otp(join_request(main, &join))
        .await
        .expect_err("the right join code is dead");
    assert_eq!(status_text(&status), JOIN_REFUSAL);
    let status = client
        .reconnect_with_otp(reconnect_request(total, &reconnect))
        .await
        .expect_err("the right reconnect code is dead");
    assert_eq!(status_text(&status), RECONNECT_REFUSAL);
    assert_eq!(
        world.join_attempts("c_main").await,
        1000,
        "a refused guess writes nothing"
    );
    // a new code is the way out
    let again = world.http_join_otp("c_main").await;
    assert_eq!(world.join_attempts("c_main").await, 0);
    client
        .join_with_otp(join_request(main, &again))
        .await
        .expect("a new code redeems");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_six_digit_code_stored_before_the_deploy_still_redeems_and_still_locks_at_five() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let total = world.id("s_total");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    world.seed_reconnect_otp("s_total", "111111", FUTURE).await;
    // five wrong guesses lock the old code, the right one included
    for n in 0..5 {
        client
            .join_with_otp(join_request(main, &format!("{:06}", 300_000 + n)))
            .await
            .expect_err("a wrong code");
    }
    let status = client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect_err("locked");
    assert_eq!(status_text(&status), JOIN_REFUSAL);
    assert_eq!(
        world.join_attempts("c_main").await,
        5,
        "the old limit, not 1000"
    );
    // the old code that was not touched still redeems, typed as before
    let reconnected = client
        .reconnect_with_otp(reconnect_request(total, "111111"))
        .await
        .expect("an old code redeems");
    assert!(!reconnected.bootstrap_token.is_empty());
}
