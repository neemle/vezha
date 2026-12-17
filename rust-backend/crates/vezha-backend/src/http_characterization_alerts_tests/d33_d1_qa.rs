//! Independent QA of VEZHA-33 wave A, slice D1 (branch `run8-d33d1-qa`). What the dev's `d33_d1` tests
//! do not reach: the atomicity claims under overlapping requests (verify-otp, the per-user channel
//! lock under a 2000-task storm, a create cancelled while it waits for the lock), the strict channel
//! delete's 500, the resend guard in a database time zone far from UTC, the Telegram link token's
//! shape, a group delete that races a rule create, and the order of the group delete's commit, the
//! connection and the NATS announcement. Nothing here asserts an equality or a delta on a
//! process-global counter.

use std::time::Duration;

use super::*;

/// A fresh `app_users` row (the `notification_channels` FK) on the raw test database.
async fn insert_user(admin: &tokio_postgres::Client, user: Uuid, email: &str) {
    admin
        .execute(
            "INSERT INTO app_users (id, email, password, name, is_admin) \
             VALUES ($1, $2, 'x', 'qa', false)",
            &[&user, &email],
        )
        .await
        .expect("a user");
}

/// `(advisory locks of this database, sessions idle in a transaction in this database)`.
async fn leaks(admin: &tokio_postgres::Client) -> (i64, i64) {
    let locks: i64 = admin
        .query_one(
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' \
             AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let idle: i64 = admin
        .query_one(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
             AND state LIKE 'idle in transaction%' AND pid <> pg_backend_pid()",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    (locks, idle)
}

async fn unverified_of(admin: &tokio_postgres::Client, user: Uuid) -> i64 {
    admin
        .query_one(
            "SELECT count(*) FROM notification_channels \
             WHERE user_id = $1 AND type = 'Email' AND NOT verified",
            &[&user],
        )
        .await
        .unwrap()
        .get(0)
}

/// 2000 creates of Email channels for three users (0, 8 and 9 unverified channels already: the cap is
/// 10) through a pool of ten places, all at once. Per user exactly the places left are admitted, no
/// create fails, no row above the cap is left, and afterwards no advisory lock and no session in an
/// open transaction survives (the lock is the transaction's: nothing leaks across the pooled
/// connections the storm reused).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_two_thousand_creates_hold_every_user_to_the_cap_and_leak_no_lock() {
    assert_clean_environment();
    let db = TestDb::create().await.expect("create the test database");
    let admin = connect_postgres(db.url(), "qa-storm-setup")
        .await
        .expect("a probe");
    let users: Vec<Uuid> = (0..3).map(|_| Uuid::new_v4()).collect();
    for (n, user) in users.iter().enumerate() {
        insert_user(&admin, *user, &format!("storm{n}@vezha.test")).await;
    }
    // The 2000 creates queue behind the ten places, and the last of them waits for the 1990 before
    // it. The pool's own acquire bound (60 s in a test process, 5 s in production) is a wall-clock
    // bound on that queue, and a starved runner exceeded it (a create answered 503 `0x00090001` at
    // 61 s). What this test proves is the cap and the leak check, not the speed of the queue: the
    // storm's pool waits for as long as the storm needs (15 minutes is far above any runner).
    let pool = channel_pool(&db, "qa-storm-pool", 10)
        .await
        .with_acquire_limit(Duration::from_secs(900));
    // 0, 8 and 9 already exist; a verified Email and a Telegram channel of user 1 do not count
    for (user, existing) in [(users[1], 8_u32), (users[2], 9)] {
        for n in 0..existing {
            assert!(matches!(
                insert_via(&pool, &email_channel_of(user, 900 + n)).await,
                Ok(crate::ChannelInsert::Created)
            ));
        }
    }
    admin
        .batch_execute(&format!(
            "INSERT INTO notification_channels (id, user_id, type, config_json, verified) VALUES \
             (gen_random_uuid(), '{}', 'Email', '{{\"email\":\"v@vezha.test\"}}', true), \
             (gen_random_uuid(), '{}', 'Telegram', '{{\"chat_id\":1}}', false)",
            users[1], users[1]
        ))
        .await
        .expect("a verified and a Telegram channel");

    // a fixed shuffle of which user each of the 2000 creates is for (xorshift, seed fixed)
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let tasks: Vec<_> = (0..2000_u32)
        .map(|n| {
            let user = users[(next() % 3) as usize];
            let pool = pool.clone();
            tokio::spawn(async move {
                let outcome = insert_via(&pool, &email_channel_of(user, n))
                    .await
                    .map_err(|err| format!("{err:?}"));
                (user, outcome)
            })
        })
        .collect();
    let mut created = [0_i64; 3];
    for task in tasks {
        let (user, outcome) = task.await.expect("the task ran");
        let slot = users.iter().position(|u| *u == user).unwrap();
        match outcome.expect("a create never fails under the storm") {
            crate::ChannelInsert::Created => created[slot] += 1,
            crate::ChannelInsert::CapReached => {}
        }
    }
    assert_eq!(created, [10, 2, 1], "exactly the places that were left");
    for user in &users {
        assert_eq!(
            unverified_of(&admin, *user).await,
            10,
            "at the cap, never above"
        );
    }
    assert_eq!(
        leaks(&admin).await,
        (0, 0),
        "no lock and no open transaction is left"
    );
    // the pool still hands out its whole size at once
    let mut held = Vec::new();
    for _ in 0..10 {
        held.push(
            tokio::time::timeout(Duration::from_secs(5), pool.get())
                .await
                .expect("no place was lost")
                .expect("a connection"),
        );
    }
}

/// A create that waits for the user's lock and is cancelled (its client went away) leaves nothing
/// behind: no row, no lock or open transaction once the holder is done, no place lost in the pool;
/// another user's create never waits for the held lock; the same user's retry is admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_create_cancelled_while_it_waits_for_the_user_lock_leaves_nothing() {
    assert_clean_environment();
    let db = TestDb::create().await.expect("create the test database");
    let admin = connect_postgres(db.url(), "qa-cancel-setup")
        .await
        .expect("a probe");
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    insert_user(&admin, a, "a@vezha.test").await;
    insert_user(&admin, b, "b@vezha.test").await;
    let pool = channel_pool(&db, "qa-cancel-pool", 3).await;

    // a probe session holds user a's lock inside an open transaction
    let holder = connect_postgres(db.url(), "qa-lock-holder")
        .await
        .expect("a holder");
    holder.batch_execute("BEGIN").await.unwrap();
    holder
        .query(
            // (the lock of the OLD create statement, written out: the adapter's create must wait behind it, S-RAW-12)
            "SELECT pg_advisory_xact_lock(hashtextextended('vezha:notification-channels:' || $1::uuid::text, 0))",
            &[&a],
        )
        .await
        .expect("the holder takes the lock");

    let waiting = tokio::time::timeout(
        Duration::from_millis(400),
        insert_via(&pool, &email_channel_of(a, 1)),
    )
    .await;
    assert!(waiting.is_err(), "the create waits for the held lock");
    // user b does not wait for a's lock (the holder keeps it for ever, so a create that waited for it
    // would never end: the bound only has to exceed what a starved runner needs for one insert)
    let other = tokio::time::timeout(
        Duration::from_secs(30),
        insert_via(&pool, &email_channel_of(b, 1)),
    )
    .await
    .expect("another user's create is not blocked by the lock of a");
    assert!(matches!(other, Ok(crate::ChannelInsert::Created)));

    // (Postgres does not notice a closed client socket while a backend waits for a lock, so the
    // cancelled create's backend may still queue until the holder is done: the checks follow the
    // release, and give the server a moment to finish with the dead session.)
    holder.batch_execute("COMMIT").await.unwrap();
    let mut state = (1_i64, 1_i64);
    for _ in 0..600 {
        state = leaks(&admin).await;
        if state == (0, 0) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        state,
        (0, 0),
        "a cancelled create left a lock or an open transaction (30 s)"
    );
    assert_eq!(
        unverified_of(&admin, a).await,
        0,
        "the cancelled create wrote nothing"
    );
    // no place of the pool of three was lost to the cancelled create
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(
            tokio::time::timeout(Duration::from_secs(5), pool.get())
                .await
                .expect("a place is free")
                .expect("a connection"),
        );
    }
    drop(held);
    assert!(matches!(
        insert_via(&pool, &email_channel_of(a, 2)).await,
        Ok(crate::ChannelInsert::Created)
    ));
    assert_eq!(unverified_of(&admin, a).await, 1);
    assert_eq!(leaks(&admin).await, (0, 0));
}

/// verify-otp under overlapping requests: one right code and twelve wrong guesses at once, twenty
/// rounds. Whatever the interleaving, the channel is verified exactly when its code is gone (the
/// two writes are one transaction: never one without the other), a 200 means both, and nothing
/// answers 5xx.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_overlapping_verifications_never_verify_without_consuming_the_code() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let code_rows = "SELECT count(*)::text FROM otps WHERE otp_type = 'email_verify' \
                     AND subject_id = '{viewer_channel_id}'";
    let mut verified_rounds = 0;
    for round in 0..20 {
        run_sql(
            &built,
            "UPDATE notification_channels SET verified = false, verify_failures = 0, \
             verify_locked_until = NULL WHERE id = '{viewer_channel_id}'",
        )
        .await;
        rearm_viewer_code(&built).await;
        let answers = futures_util::future::join_all((0..13).map(|i| {
            let code = if i % 4 == 0 { "TEST-CODE" } else { "000000" };
            verify_with(&built, Who::Viewer, VERIFY_OTP, code)
        }))
        .await;
        for answer in &answers {
            assert!(
                matches!(answer.status.as_u16(), 200 | 400 | 429),
                "round {round}: {} {}",
                answer.status,
                answer.text()
            );
        }
        let verified = viewer_channel_column(&built, "verified").await == "true";
        let consumed = scalar(&built, code_rows).await == "0";
        assert_eq!(
            verified, consumed,
            "round {round}: verified without consuming, or the reverse"
        );
        if answers.iter().any(|a| a.status == StatusCode::OK) {
            assert!(verified && consumed, "round {round}: a 200 is both writes");
            verified_rounds += 1;
        }
    }
    assert!(
        verified_rounds > 0,
        "the right code was never admitted in 20 rounds"
    );
}

/// Eight right codes at once: at least one verifies, the channel ends verified with its code gone and
/// every answer is a 200 (the code was compared), 400 (it was already consumed) or 429 (its guesses
/// were used up); no 5xx and no second channel row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_double_verification_with_the_right_code_is_idempotent() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let answers = futures_util::future::join_all(
        (0..8).map(|_| verify_with(&built, Who::Viewer, VERIFY_OTP, "TEST-CODE")),
    )
    .await;
    assert!(
        answers.iter().any(|a| a.status == StatusCode::OK),
        "{:?}",
        answers.iter().map(|a| a.text()).collect::<Vec<_>>()
    );
    for answer in &answers {
        assert!(
            matches!(answer.status.as_u16(), 200 | 400 | 429),
            "{} {}",
            answer.status,
            answer.text()
        );
    }
    assert_eq!(viewer_channel_column(&built, "verified").await, "true");
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM otps WHERE otp_type = 'email_verify' \
             AND subject_id = '{viewer_channel_id}'"
        )
        .await,
        "0"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM notification_channels WHERE id = '{viewer_channel_id}'"
        )
        .await,
        "1"
    );
}

const FAIL_CHANNEL_VERIFY: &str = "CREATE FUNCTION qa_d1_refuse_verify() RETURNS trigger \
     LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'planted failure'; END $f$; \
     CREATE TRIGGER qa_d1_refuse_verify BEFORE UPDATE ON notification_channels \
     FOR EACH ROW WHEN (NEW.verified AND NOT OLD.verified) EXECUTE FUNCTION qa_d1_refuse_verify();";

/// The other half of the pair: with the FIRST statement (the `verified` update) failing, the code is
/// not consumed either, the answer is the fixed database error and carries nothing of the failure,
/// and the retry (the pool replaced the connection the failed transaction closed) verifies.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_verification_whose_channel_update_fails_consumes_no_code() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let code_rows = "SELECT count(*)::text FROM otps WHERE otp_type = 'email_verify' \
                     AND subject_id = '{viewer_channel_id}'";
    run_sql(&built, FAIL_CHANNEL_VERIFY).await;
    let failed = verify_with(&built, Who::Viewer, VERIFY_OTP, "TEST-CODE").await;
    assert_eq!(
        (failed.status, code_of(&failed).as_deref()),
        (StatusCode::INTERNAL_SERVER_ERROR, Some("0x00FF0002")),
        "{}",
        failed.text()
    );
    assert!(!failed.text().contains("planted"), "{}", failed.text());
    assert_eq!(viewer_channel_column(&built, "verified").await, "false");
    assert_eq!(
        scalar(&built, code_rows).await,
        "1",
        "the code is still stored"
    );
    run_sql(
        &built,
        "DROP TRIGGER qa_d1_refuse_verify ON notification_channels",
    )
    .await;
    let retried = verify_with(&built, Who::Viewer, VERIFY_OTP, "TEST-CODE").await;
    assert_eq!(retried.status, StatusCode::OK, "{}", retried.text());
    assert_eq!(viewer_channel_column(&built, "verified").await, "true");
    assert_eq!(scalar(&built, code_rows).await, "0");
}

const KILL_THE_BACKEND: &str = "CREATE FUNCTION qa_d1_kill() RETURNS trigger LANGUAGE plpgsql AS \
     $f$ BEGIN PERFORM pg_terminate_backend(pg_backend_pid()); PERFORM pg_sleep(2); RETURN NULL; END $f$;";

/// A crash between the statements of each D1 transaction (the server backend is terminated by a
/// planted trigger right after the first statement ran): the first statement is undone on its own, the
/// answer is the 500 and the next request works on a fresh connection; with the trigger gone the retry
/// completes. verify-otp (the code's delete kills it), the channel delete (the code's delete) and the
/// group delete (the audit insert).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_backend_killed_between_the_statements_leaves_the_first_one_undone() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    run_sql(&built, KILL_THE_BACKEND).await;
    let code_rows = "SELECT count(*)::text FROM otps WHERE otp_type = 'email_verify' \
                     AND subject_id = '{viewer_channel_id}'";

    // verify-otp: the channel update ran, the code's delete killed the session
    run_sql(
        &built,
        "CREATE TRIGGER qa_d1_kill_otps BEFORE DELETE ON otps \
         FOR EACH ROW EXECUTE FUNCTION qa_d1_kill()",
    )
    .await;
    let failed = verify_with(&built, Who::Viewer, VERIFY_OTP, "TEST-CODE").await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        failed.text()
    );
    assert_eq!(
        viewer_channel_column(&built, "verified").await,
        "false",
        "the update was undone"
    );
    assert_eq!(scalar(&built, code_rows).await, "1");

    // the channel delete: the channel's delete ran, the code's delete killed the session
    let failed = call(
        &built,
        Some(Who::Viewer),
        "DELETE",
        VIEWER_CHANNEL_PATH,
        None,
    )
    .await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        failed.text()
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM notification_channels WHERE id = '{viewer_channel_id}'"
        )
        .await,
        "1",
        "the channel delete was undone"
    );
    assert_eq!(scalar(&built, code_rows).await, "1");
    run_sql(&built, "DROP TRIGGER qa_d1_kill_otps ON otps").await;
    let retried = verify_with(&built, Who::Viewer, VERIFY_OTP, "TEST-CODE").await;
    assert_eq!(retried.status, StatusCode::OK, "{}", retried.text());

    // the group delete: the detach ran, the audit insert killed the session
    let group = "/api/clusters/{cluster_id}/alert-rule-groups/{owner_group_id}";
    let members = "SELECT count(*)::text FROM alert_rules WHERE group_id = '{owner_group_id}'";
    run_sql(
        &built,
        "UPDATE alert_rules SET group_id = '{owner_group_id}' WHERE id = '{rule_id}'; \
         CREATE TRIGGER qa_d1_kill_audit BEFORE INSERT ON audit_log \
         FOR EACH ROW EXECUTE FUNCTION qa_d1_kill()",
    )
    .await;
    assert_eq!(scalar(&built, members).await, "1");
    let failed = call(&built, Some(Who::Owner), "DELETE", group, None).await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        failed.text()
    );
    assert_eq!(scalar(&built, members).await, "1", "the detach was undone");
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM alert_rule_groups WHERE id = '{owner_group_id}'"
        )
        .await,
        "1"
    );
    run_sql(&built, "DROP TRIGGER qa_d1_kill_audit ON audit_log").await;
    let retried = call(&built, Some(Who::Owner), "DELETE", group, None).await;
    assert_eq!(retried.status, StatusCode::NO_CONTENT, "{}", retried.text());
    assert_eq!(scalar(&built, members).await, "0");
}

/// The strict channel delete: a failing delete of the channel row OR of its code leaves both rows,
/// answers the one fixed 500 (`0x00FF0002`, the message of the step, nothing of the failure or the
/// SQL), and the next request works.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_strict_channel_delete_answers_one_fixed_500_for_either_failing_step() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let rows = "SELECT (SELECT count(*) FROM notification_channels WHERE id = '{viewer_channel_id}')\
                ::text || ',' || (SELECT count(*) FROM otps WHERE otp_type = 'email_verify' \
                AND subject_id = '{viewer_channel_id}')::text";
    assert_eq!(scalar(&built, rows).await, "1,1");
    for (table, step) in [
        (
            "otps",
            "failed to remove the verification code of a deleted channel",
        ),
        (
            "notification_channels",
            "failed to delete notification channel",
        ),
    ] {
        run_sql(
            &built,
            &format!(
                "CREATE FUNCTION qa_d1_refuse_delete() RETURNS trigger LANGUAGE plpgsql AS \
                 $f$ BEGIN RAISE EXCEPTION 'planted failure'; END $f$; \
                 CREATE TRIGGER qa_d1_refuse_delete BEFORE DELETE ON {table} \
                 FOR EACH ROW EXECUTE FUNCTION qa_d1_refuse_delete();"
            ),
        )
        .await;
        let failed = call(
            &built,
            Some(Who::Viewer),
            "DELETE",
            VIEWER_CHANNEL_PATH,
            None,
        )
        .await;
        assert_eq!(
            (failed.status, code_of(&failed).as_deref()),
            (StatusCode::INTERNAL_SERVER_ERROR, Some("0x00FF0002")),
            "{table}: {}",
            failed.text()
        );
        assert_eq!(failed.json()["error"], step, "{table}");
        let text = failed.text();
        assert!(
            !text.contains("planted") && !text.to_lowercase().contains("delete from"),
            "{table}: {text}"
        );
        assert_eq!(
            scalar(&built, rows).await,
            "1,1",
            "{table}: nothing was deleted"
        );
        run_sql(
            &built,
            &format!(
                "DROP TRIGGER qa_d1_refuse_delete ON {table}; DROP FUNCTION qa_d1_refuse_delete();"
            ),
        )
        .await;
    }
    let deleted = call(
        &built,
        Some(Who::Viewer),
        "DELETE",
        VIEWER_CHANNEL_PATH,
        None,
    )
    .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    assert_eq!(scalar(&built, rows).await, "0,0");
}

/// The resend guard compares instants, not wall-clock text: a database whose time zone is 14 hours
/// ahead of UTC, or 11 behind, blocks a send for a code stored 1 minute ago (540 s left) and lets
/// one through for a code stored 2.5 minutes ago (450 s left).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_resend_guard_does_not_depend_on_the_database_time_zone() {
    assert_clean_environment();
    for zone in ["Pacific/Kiritimati", "Pacific/Pago_Pago"] {
        let built = crate::characterization::build_database_app_in_zone(
            &SUITE,
            Env::Mail(MailMode::Accept),
            &TestDirs::create(),
            Some(zone),
        )
        .await;
        let path = "/api/notifications/channels/{owner_unverified_channel_id}/send-otp";
        let row = |seconds: i64| {
            format!(
                "INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES \
                 ('email_verify', '{{owner_unverified_channel_id}}', '111111', \
                  NOW() + interval '{seconds} seconds') \
                 ON CONFLICT (otp_type, subject_id) DO UPDATE \
                 SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0"
            )
        };
        run_sql(&built, &row(540)).await;
        let blocked = call(&built, Some(Who::Owner), "POST", path, None).await;
        assert_eq!(
            (blocked.status, code_of(&blocked).as_deref()),
            (StatusCode::BAD_REQUEST, Some("0x0006000F")),
            "{zone}: {}",
            blocked.text()
        );
        assert_eq!(mails(&built), 0, "{zone}");
        run_sql(&built, &row(450)).await;
        let sent = call(&built, Some(Who::Owner), "POST", path, None).await;
        assert_eq!(sent.status, StatusCode::OK, "{zone}: {}", sent.text());
        assert_eq!(mails(&built), 1, "{zone}");
    }
}

/// VEZHA-131: forty link tokens by one user are forty distinct lower-case hex v4 uuids, each a row of
/// the caller's own that is unused and expires in about 15 minutes; another user's call adds its own
/// row; an anonymous call stores nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_telegram_link_tokens_are_random_distinct_and_the_callers_own() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let mut tokens = std::collections::BTreeSet::new();
    for _ in 0..40 {
        let link = call(&built, Some(Who::Owner), "POST", TELEGRAM_LINK, None).await;
        assert_eq!(link.status, StatusCode::OK, "{}", link.text());
        let token = link.json()["token"].as_str().expect("a token").to_string();
        assert!(
            token.len() == 32
                && token
                    .chars()
                    .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
            "{token}"
        );
        assert_eq!(token.as_bytes()[12], b'4', "a v4 (random) uuid: {token}");
        assert!(tokens.insert(token), "a token was handed out twice");
    }
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM telegram_link_tokens WHERE user_id = '{owner_user_id}' \
             AND used_at IS NULL AND expires_at > NOW() + interval '14 minutes' \
             AND expires_at <= NOW() + interval '15 minutes'"
        )
        .await,
        "40"
    );
    let other = call(&built, Some(Who::Viewer), "POST", TELEGRAM_LINK, None).await;
    assert_eq!(other.status, StatusCode::OK, "{}", other.text());
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM telegram_link_tokens WHERE user_id = '{owner_user_id}'"
        )
        .await,
        "40",
        "another user's token is not the owner's"
    );
    let anonymous = call(&built, None, "POST", TELEGRAM_LINK, None).await;
    assert_eq!(
        anonymous.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        anonymous.text()
    );
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM telegram_link_tokens").await,
        "41"
    );
}

/// FIXED (finding 1 of the D1 QA; it was a pinned defect: a rule create read the group, then
/// inserted the rule, with no foreign key from `alert_rules.group_id` and no lock on the group row,
/// so a group delete that committed between the two left a rule naming a group that is gone, which
/// the evaluator never fires). The rule write now locks the group row (`FOR KEY SHARE`) in the
/// transaction of its INSERT and the group delete takes the row `FOR UPDATE` before it detaches the
/// rules. The window is staged deterministically as before: a planted trigger parks the rule's
/// INSERT for 2 s and the delete is sent meanwhile. The delete now waits for the create's commit,
/// then detaches the new rule: both answer, and the rule is stored with NO group.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_rule_created_while_its_group_is_deleted_is_detached_by_the_delete_not_left_dangling() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let made = call(&built, Some(Who::Owner), "POST", GROUPS, Some(GROUP_BODY)).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    let group = made.json()["id"].as_str().expect("a group id").to_string();
    run_sql(
        &built,
        "CREATE FUNCTION qa_d1_park() RETURNS trigger LANGUAGE plpgsql AS \
         $f$ BEGIN PERFORM pg_sleep(2); RETURN NEW; END $f$; \
         CREATE TRIGGER qa_d1_park BEFORE INSERT ON alert_rules \
         FOR EACH ROW EXECUTE FUNCTION qa_d1_park()",
    )
    .await;
    let probe = connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "qa-park-probe",
    )
    .await
    .expect("a probe");
    let body = RULE_BODY_IN_GROUP.replace("{group}", &group);
    let delete_path = format!("{GROUPS}/{group}");
    let create = call(&built, Some(Who::Owner), "POST", RULES_PATH, Some(&body));
    let delete_in_the_window = async {
        // wait until the rule's INSERT is parked in the trigger: the group was read before that
        let mut parked = false;
        for _ in 0..200 {
            let n: i64 = probe
                .query_one(
                    "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
                     AND wait_event = 'PgSleep' AND query LIKE '%INSERT INTO alert_rules%'",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            if n > 0 {
                parked = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(parked, "the rule insert never reached the planted trigger");
        call(&built, Some(Who::Owner), "DELETE", &delete_path, None).await
    };
    let (created, deleted) = futures_util::future::join(create, delete_in_the_window).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM alert_rules r WHERE r.group_id = '{group}' \
                 AND NOT EXISTS (SELECT 1 FROM alert_rule_groups g WHERE g.id = r.group_id)"
            )
        )
        .await,
        "0",
        "no rule keeps the id of the deleted group"
    );
    let rule_id = created.json()["id"]
        .as_str()
        .expect("a rule id")
        .to_string();
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM alert_rules WHERE id = '{rule_id}' AND group_id IS NULL"
            )
        )
        .await,
        "1",
        "the rule the create committed is there, detached by the delete"
    );
}

/// A verification and a channel delete touch the stored code of THEIR channel only: another
/// channel's code, and a row of another type that happens to carry the same subject, are still
/// there afterwards.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_verification_and_a_delete_consume_only_the_code_of_their_own_channel() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let count_of = |filter: &'static str| format!("SELECT count(*)::text FROM otps WHERE {filter}");
    let owners =
        count_of("otp_type = 'email_verify' AND subject_id = '{owner_unverified_channel_id}'");
    let join_row = count_of("otp_type = 'cluster_join' AND subject_id = '{viewer_channel_id}'");
    let viewers = count_of("otp_type = 'email_verify' AND subject_id = '{viewer_channel_id}'");
    run_sql(
        &built,
        "INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES \
         ('email_verify', '{owner_unverified_channel_id}', '222222', NOW() + interval '10 minutes'), \
         ('cluster_join', '{viewer_channel_id}', 'JOINCODE', NOW() + interval '10 minutes') \
         ON CONFLICT (otp_type, subject_id) DO UPDATE \
         SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0",
    )
    .await;
    let verified = verify_with(&built, Who::Viewer, VERIFY_OTP, "TEST-CODE").await;
    assert_eq!(verified.status, StatusCode::OK, "{}", verified.text());
    assert_eq!(scalar(&built, &viewers).await, "0");
    assert_eq!(
        scalar(&built, &owners).await,
        "1",
        "another channel's code survives a verification"
    );
    assert_eq!(
        scalar(&built, &join_row).await,
        "1",
        "a row of another type survives a verification"
    );

    rearm_viewer_code(&built).await;
    let deleted = call(
        &built,
        Some(Who::Viewer),
        "DELETE",
        VIEWER_CHANNEL_PATH,
        None,
    )
    .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    assert_eq!(scalar(&built, &viewers).await, "0");
    assert_eq!(
        scalar(&built, &owners).await,
        "1",
        "another channel's code survives a delete"
    );
    assert_eq!(
        scalar(&built, &join_row).await,
        "1",
        "a row of another type survives a delete"
    );
}

/// The resend guard reads the row of the channel the send is for: another channel's fresh code does
/// not block this one, and this one's own fresh code still does.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_resend_guard_reads_the_row_of_the_channel_it_sends_to() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    run_sql(
        &built,
        "DELETE FROM otps WHERE otp_type = 'email_verify' \
         AND subject_id = '{owner_unverified_channel_id}'; \
         UPDATE otps SET expires_at = NOW() + interval '590 seconds' \
         WHERE otp_type = 'email_verify' AND subject_id = '{viewer_channel_id}'",
    )
    .await;
    let sent = send_to(&built, Who::Owner, "{owner_unverified_channel_id}").await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.text());
    assert_eq!(mails(&built), 1);
    let blocked = send_to(&built, Who::Viewer, "{viewer_channel_id}").await;
    assert_eq!(
        (blocked.status, code_of(&blocked).as_deref()),
        (StatusCode::BAD_REQUEST, Some("0x0006000F")),
        "{}",
        blocked.text()
    );
    assert_eq!(mails(&built), 1);
}

/// Eight send-otp requests for ONE channel at once (a double click, or two replicas): the guard is a
/// read of the `otps` row, not a lock, so more than one of them may pass it before the first code is
/// stored (measured and printed), but the per-address cap bounds the damage: at most three mails, each
/// request answered 200 or with the guard's / the cap's refusal, never a 5xx, and one code row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_parallel_sends_to_one_channel_are_bounded_and_leave_one_code_row() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    run_sql(
        &built,
        "DELETE FROM otps WHERE otp_type = 'email_verify' \
         AND subject_id = '{owner_unverified_channel_id}'",
    )
    .await;
    let answers = futures_util::future::join_all(
        (0..8).map(|_| send_to(&built, Who::Owner, "{owner_unverified_channel_id}")),
    )
    .await;
    for answer in &answers {
        assert!(
            matches!(answer.status.as_u16(), 200 | 400 | 429),
            "{} {}",
            answer.status,
            answer.text()
        );
    }
    let sent = mails(&built);
    eprintln!("qa parallel sends: {sent} mail(s) for 8 simultaneous requests to one channel");
    assert!((1..=3).contains(&sent), "{sent} mails");
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM otps WHERE otp_type = 'email_verify' \
             AND subject_id = '{owner_unverified_channel_id}'"
        )
        .await,
        "1"
    );
}

/// The two cells of the ownership rule (VEZHA-125, VEZHA-121) that only the deleted in-memory table
/// asserted over HTTP: a creator demoted to Viewer keeps the right to change and delete the rule, a
/// creator who has left the cluster loses it (the same 403 codes of the database path, nothing
/// written, and no audit row for the refused call).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_demoted_creator_keeps_the_rule_and_one_who_left_the_cluster_loses_it() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let path = "/api/clusters/{cluster_id}/alert-rules/{manager_rule_id}";
    let threshold = "SELECT warn_threshold::text FROM alert_rules WHERE id = '{manager_rule_id}'";
    assert_eq!(scalar(&built, threshold).await, "20");
    run_sql(
        &built,
        "UPDATE cluster_members SET role = 'Viewer' \
         WHERE cluster_id = '{cluster_id}' AND user_id = '{manager_user_id}'",
    )
    .await;
    let kept = call(
        &built,
        Some(Who::Manager),
        "PUT",
        path,
        Some(r#"{"warnThreshold":65}"#),
    )
    .await;
    assert_eq!(
        kept.status,
        StatusCode::OK,
        "demoted creator: {}",
        kept.text()
    );
    assert_eq!(scalar(&built, threshold).await, "65");

    run_sql(
        &built,
        "DELETE FROM cluster_members \
         WHERE cluster_id = '{cluster_id}' AND user_id = '{manager_user_id}'",
    )
    .await;
    let audit = scalar(&built, "SELECT count(*)::text FROM audit_log").await;
    let update = call(
        &built,
        Some(Who::Manager),
        "PUT",
        path,
        Some(r#"{"warnThreshold":30}"#),
    )
    .await;
    assert_eq!(
        (update.status, code_of(&update).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x00050006")),
        "{}",
        update.text()
    );
    let delete = call(&built, Some(Who::Manager), "DELETE", path, None).await;
    assert_eq!(
        (delete.status, code_of(&delete).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x0005000A")),
        "{}",
        delete.text()
    );
    assert_eq!(
        scalar(&built, threshold).await,
        "65",
        "a refused call changes nothing"
    );
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM audit_log").await,
        audit
    );
}

const GROUPS: &str = "/api/clusters/{cluster_id}/alert-rule-groups";
const RULES_PATH: &str = "/api/clusters/{cluster_id}/alert-rules";
const RULE_BODY_IN_GROUP: &str = r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":71,"critEnabled":false,"groupId":"{group}"}"#;
const TELEGRAM_LINK: &str = "/api/notifications/telegram/link";
const VIEWER_CHANNEL_PATH: &str = "/api/notifications/channels/{viewer_channel_id}";

/// The text of the function `name` of `main.rs`, from its `async fn` line to the next top-level item.
fn function_body(source: &str, name: &str) -> String {
    let start = source
        .find(&format!("\nasync fn {name}("))
        .unwrap_or_else(|| panic!("no `async fn {name}`"));
    let rest = &source[start + 1..];
    let end = rest[1..].find("\n}\n").map(|n| n + 4).unwrap_or(rest.len());
    rest[..end].to_string()
}

/// The group delete: ONE transaction (the detach and the audited delete between `begin` and
/// `commit`), the commit before the connection is given back, the connection given back (not inside
/// a branch) before the evaluator is told, and no announcement before the commit.
#[test]
fn qa_the_group_delete_commits_then_gives_the_connection_back_then_announces() {
    let source = crate::source_corpus::MAIN;
    let body = function_body(source, "delete_alert_rule_group");
    let at = |needle: &str| {
        body.find(needle)
            .unwrap_or_else(|| panic!("delete_alert_rule_group: no `{needle}`"))
    };
    let (begin, detach, delete, commit, give_back, announce) = (
        at(".begin()"),
        at("UPDATE alert_rules SET group_id = NULL"),
        at("DELETE_ALERT_RULE_GROUP_SQL"),
        at("tx.commit()"),
        at("drop(_pool_guard);"),
        at("alert_eval::announce_rules_changed("),
    );
    assert!(
        begin < detach
            && detach < delete
            && delete < commit
            && commit < give_back
            && give_back < announce,
        "order: begin {begin}, detach {detach}, delete {delete}, commit {commit}, give back {give_back}, announce {announce}"
    );
    assert_eq!(
        body.matches("announce_rules_changed(").count(),
        1,
        "one announcement, after the commit (a rolled-back delete announces nothing)"
    );
    let indent = |at: usize| {
        let line_start = body[..at].rfind('\n').map_or(0, |n| n + 1);
        body[line_start..at].len()
    };
    assert_eq!(
        indent(give_back),
        indent(announce),
        "the give-back is not conditional"
    );
}

/// The channel transactions of D1: the verification and the delete each run both statements between
/// one `begin` and one `commit`, and the insert takes the user's lock inside its transaction before
/// the guarded insert.
#[test]
fn qa_the_channel_pairs_run_inside_one_transaction_each() {
    // VEZHA-29 S-RAW-12: the statements moved to the adapter's units (`personal_channels.rs`); the property is the same and is read where
    // the code is now: each unit is ONE `transaction` (diesel-async's, begin and commit are its own) and its statements run inside it in
    // the order below. (The behaviour is run, not only read, by `personal_channels_contract.rs` of the adapter: a planted trigger that
    // refuses the second statement leaves the first rolled back.)
    let source: &str = &include_str!("../../../vezha-adapter-postgres/src/personal_channels.rs")
        .replace("\r\n", "\n");
    for (name, first, second) in [
        ("verify_unit", "nc::verified.eq(true)", "diesel::delete("),
        ("delete_unit", "diesel::delete(nc::table", "diesel::delete("),
        (
            "create",
            "pg_advisory_xact_lock(",
            "diesel::insert_into(nc::table)",
        ),
    ] {
        let body = function_body(source, name);
        let begin = body
            .find(".transaction::<")
            .unwrap_or_else(|| panic!("{name}: no transaction"));
        let one = body
            .find(first)
            .unwrap_or_else(|| panic!("{name}: no `{first}`"));
        let two = body[one + first.len()..]
            .find(second)
            .map(|n| n + one + first.len())
            .unwrap_or_else(|| panic!("{name}: no `{second}` after the first statement"));
        assert!(
            begin < one && one < two,
            "{name}: transaction {begin}, {first} {one}, {second} {two}"
        );
        assert_eq!(
            body.matches(".transaction::<").count(),
            1,
            "{name}: one transaction"
        );
        // the units hold their connection through the transaction only: nothing runs on `conn` outside it
        assert!(
            !body[..begin].contains(".execute(conn")
                && !body[..begin].contains(".execute(&mut conn"),
            "{name}: a statement before the transaction"
        );
    }
}
