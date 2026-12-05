//! VEZHA-208 E-UX1 QA: the join-code mint under CONCURRENT mints, on a real Postgres.
//!
//! `JOIN_OTP_UPSERT_SQL` reads the row it overwrites with a CTE on the statement's snapshot and takes
//! no lock, so the answer (`replacedPrevious`, `previousExpiresAt`) is advice. These tests pin what is
//! guaranteed whatever the interleaving (exactly one code is current and it is one a minter was
//! handed; a voided code is never in any answer; the stored guess count is zero) and MEASURE what is
//! not (how many of N concurrent answers say `replacedPrevious: false` although each of them voided
//! the code of another).

use axum::http::StatusCode;
use futures_util::future::join_all;

use super::{GENERATE_OTP, SUITE};
use crate::characterization::{
    Built, Env, TestDirs, Who, assert_clean_environment, build_database_app, call, scalar,
};

const MINTS: usize = 12;

async fn mint(built: &Built) -> serde_json::Value {
    let response = call(built, Some(Who::Owner), "POST", GENERATE_OTP, Some("{}")).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    response.json()
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn concurrent_mints_leave_exactly_one_current_code_that_a_minter_was_handed() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    // the fixture holds a live code: start from an empty cluster as well as from a full one
    for start_empty in [true, false] {
        if start_empty {
            built
                .exec_sql(
                    "eux1-qa-clear",
                    "DELETE FROM cluster_join_otps WHERE cluster_id = '{cluster_id}'",
                )
                .await;
        }
        let answers = join_all((0..MINTS).map(|_| mint(&built))).await;
        let stored = scalar(
            &built,
            "SELECT otp FROM cluster_join_otps WHERE cluster_id = '{cluster_id}'",
        )
        .await;
        let attempts = scalar(
            &built,
            "SELECT attempts::text FROM cluster_join_otps WHERE cluster_id = '{cluster_id}'",
        )
        .await;
        assert_eq!(attempts, "0", "a fresh code starts with no guesses");
        let codes: Vec<&str> = answers
            .iter()
            .map(|a| a["otp"].as_str().expect("a code"))
            .collect();
        let winners = codes.iter().filter(|c| **c == stored).count();
        assert_eq!(
            winners, 1,
            "exactly one minter holds the code that works (start_empty={start_empty}): stored {stored}, handed {codes:?}"
        );
        // no answer carries any code but its own
        for (i, answer) in answers.iter().enumerate() {
            let text = answer.to_string();
            for (j, other) in codes.iter().enumerate() {
                if i != j && other != &codes[i] {
                    assert!(
                        !text.contains(other),
                        "answer {i} leaks the code of mint {j}: {text}"
                    );
                }
            }
        }
        let said_false = answers
            .iter()
            .filter(|a| a["replacedPrevious"] == false)
            .count();
        let said_true = answers
            .iter()
            .filter(|a| a["replacedPrevious"] == true)
            .count();
        // a `true` always carries an expiry, a `false` never does
        for answer in &answers {
            assert_eq!(
                answer["replacedPrevious"] == true,
                answer.get("previousExpiresAt").is_some(),
                "{answer}"
            );
        }
        println!(
            "QA-EUX1 concurrent mints: start_empty={start_empty} mints={MINTS} said_false={said_false} said_true={said_true} (every mint after the first voided a live code)"
        );
        if start_empty {
            // N mints from an empty cluster: N-1 of them voided another mint's code. The honest
            // answer would be `false` once; the snapshot read lets several say it.
            println!(
                "QA-EUX1 measured: of {MINTS} mints on an EMPTY cluster {said_false} said replacedPrevious=false (an exact answer would be 1)"
            );
        }
    }
}
