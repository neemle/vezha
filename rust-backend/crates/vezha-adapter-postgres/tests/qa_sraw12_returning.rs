//! VEZHA-29 S-RAW-12 QA: the `get_result` trap (finding F-1 of the slice) proved DETERMINISTICALLY, on every write of the two ports, and
//! swept over the writes of the adapters that are already merged.
//!
//! diesel-async's `get_result` takes the FIRST row of the answer and DROPS the stream. A server error that comes AFTER that row is read by
//! nobody: the call answers Ok for a statement the server rolled back. What comes after the rows of an AUTOCOMMIT statement is its COMMIT
//! (the row went out, the COMMIT then fails: a connection killed in between, a deferred constraint, a full disk). A plain AFTER ROW trigger
//! does NOT do it (the server runs a `RETURNING` statement to its end, triggers included, before it sends the first row: measured, the
//! first draft of this file); a DEFERRED CONSTRAINT TRIGGER that raises does it every time (it fires at the COMMIT, after the row was sent),
//! so a write that goes back to `get_result` is red on the first run. A write inside an explicit transaction is not exposed to this: its
//! COMMIT is a statement of its own whose error the caller reads.
//!
//! * `the_trap_exists`: the premise, on a typed `UPDATE .. RETURNING` of `otps` (`get_result` answers Ok, `get_results` answers the error).
//! * `every_write_of_the_two_ports_is_an_error_when_the_statement_fails_after_its_first_row`: the 20 methods of the two ports that write
//!   (each against a trigger that raises after the row on the table it writes), each an ERROR with the stored state untouched.
//! * `the_merged_adapters_that_answer_from_a_get_result` records, for the `get_result` writes of the adapters already on main (the sweep
//!   of the QA), what they answer under the same trigger. RECORDED, not asserted: those are other slices' statements (the finding is in
//!   TESTING.md `S-RAW-12 QA`).

mod common;

use std::sync::Arc;

use common::favorites_db::FavoritesDb;
use common::mcp_db::RealMcpFixture;
use common::personal_db::{RealMailFixture, RealPersonalFixture};
use diesel::prelude::*;
use diesel_async::{RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::schema::otps;
use vezha_adapter_postgres::{PgMailGuard, PgMcpStore, PgPersonalChannels};
use vezha_application::mail_guard::{MailGuard, SendKey};
use vezha_application::mcp_store::{AuditRow, McpStore};
use vezha_application::personal_channels::{
    DeadLetterRecord, NewPersonalChannel, PersonalChannels,
};
use vezha_application::testing::{
    MailGuardFixture, McpFixture, PersonalFixture, mail_guard_base_instant,
};
use vezha_domain::datetime::{self, Timestamp};

const RAISE: &str = "CREATE OR REPLACE FUNCTION qa_raise() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'qa: planted after the row' USING ERRCODE = 'P0001'; END $$;";

fn now() -> Timestamp {
    datetime::from_unix(time::OffsetDateTime::now_utc().unix_timestamp(), 0).expect("an instant")
}

async fn plant_after(db: &FavoritesDb, table: &str) {
    let mut probe = db.connection().await;
    probe
        .batch_execute(&format!(
            "{RAISE} CREATE CONSTRAINT TRIGGER qa_after_{table} AFTER INSERT OR UPDATE OR DELETE ON {table} DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION qa_raise();"
        ))
        .await
        .expect("plant");
}

async fn unplant(db: &FavoritesDb, table: &str) {
    let mut probe = db.connection().await;
    probe
        .batch_execute(&format!("DROP TRIGGER qa_after_{table} ON {table};"))
        .await
        .expect("unplant");
}

fn email(id: Uuid, user: Uuid) -> NewPersonalChannel {
    NewPersonalChannel {
        id,
        user_id: user,
        channel_type: "Email".into(),
        config_json: r#"{"email":"qa@vezha.test"}"#.into(),
        display_name: None,
        created_at: now(),
    }
}

/// The premise: the trap exists in the version of diesel-async this tree builds with.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_trap_exists() {
    let db = FavoritesDb::create().await;
    let fixture = RealPersonalFixture::connect(db.url()).await;
    let user = fixture.user().await;
    let channel = Uuid::new_v4();
    let store = PgPersonalChannels::new(db.pool(2));
    store
        .create_channel(&email(channel, user), 10)
        .await
        .unwrap();
    fixture
        .put_code(channel, "123456", datetime::plus_seconds(now(), 600), 0)
        .await;
    plant_after(&db, "otps").await;
    let mut conn = db.connection().await;
    let first_row = diesel::update(otps::table.filter(otps::subject_id.eq(channel)))
        .set(otps::attempts.eq(otps::attempts + 1))
        .returning(otps::attempts)
        .get_result::<i32>(&mut conn)
        .await;
    let mut conn = db.connection().await;
    let whole = diesel::update(otps::table.filter(otps::subject_id.eq(channel)))
        .set(otps::attempts.eq(otps::attempts + 1))
        .returning(otps::attempts)
        .get_results::<i32>(&mut conn)
        .await;
    eprintln!("get_result under an AFTER-row error: {first_row:?}; get_results: {whole:?}");
    assert!(
        first_row.is_ok(),
        "the premise of the QA: get_result answers Ok for a statement the server rolled back ({first_row:?})"
    );
    assert!(whole.is_err(), "the whole stream shows the error");
    unplant(&db, "otps").await;
    assert_eq!(
        fixture.code(channel).await.unwrap().attempts,
        0,
        "nothing was stored by either"
    );
}

/// Every call that answered Ok for a statement the server rolled back (the test lists them all at its end, so a run that plants several
/// `get_result`s names each of them).
static ANSWERED_OK: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

macro_rules! must_fail {
    ($what:literal, $call:expr) => {{
        let answer = $call.await;
        if answer.is_ok() {
            ANSWERED_OK
                .lock()
                .unwrap()
                .push(format!("{}: {:?}", $what, answer));
        }
    }};
}

/// Every write of both ports, against a trigger that raises AFTER the row: an error, and the state as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_write_of_the_two_ports_is_an_error_when_the_statement_fails_after_its_first_row() {
    let db = FavoritesDb::create().await;
    let fixture = RealPersonalFixture::connect(db.url()).await;
    let mail_fixture = RealMailFixture::connect(db.url()).await;
    let store = PgPersonalChannels::new(db.pool(4));
    let mail = PgMailGuard::new(db.pool(4));
    let user = fixture.user().await;
    let channel = Uuid::new_v4();
    store
        .create_channel(&email(channel, user), 10)
        .await
        .unwrap();
    let t0 = now();
    let expires = datetime::plus_seconds(t0, 600);

    // take_verify_attempt: the guess is counted or the call is an error
    fixture.put_code(channel, "424242", expires, 0).await;
    plant_after(&db, "otps").await;
    must_fail!(
        "take_verify_attempt",
        store.take_verify_attempt(channel, t0, 5)
    );
    must_fail!(
        "store_verification_code",
        store.store_verification_code(channel, "999999", expires)
    );
    unplant(&db, "otps").await;
    let code = fixture.code(channel).await.unwrap();
    assert_eq!((code.code.as_str(), code.attempts), ("424242", 0));

    // the lifetime attempt, the rename, the verification unit, the delete unit and the create: the channel table
    plant_after(&db, "notification_channels").await;
    must_fail!(
        "take_lifetime_attempt",
        store.take_lifetime_attempt(channel, t0, datetime::plus_seconds(t0, 86_400), 25)
    );
    must_fail!(
        "rename_channel",
        store.rename_channel(channel, user, Some("renamed"))
    );
    must_fail!("verify_channel", store.verify_channel(channel));
    must_fail!("delete_channel", store.delete_channel(channel));
    let fresh = Uuid::new_v4();
    must_fail!(
        "create_channel",
        store.create_channel(&email(fresh, user), 10)
    );
    unplant(&db, "notification_channels").await;
    let stored = fixture.channel(channel).await.unwrap();
    assert_eq!(
        (
            stored.failures,
            stored.verified,
            stored.display_name.clone()
        ),
        (0, false, None),
        "the channel is as it was"
    );
    assert!(
        fixture.channel(fresh).await.is_none(),
        "nothing was created"
    );
    assert!(fixture.code(channel).await.is_some(), "the code stays");

    // the link tokens: the mint, the sweep and the redemption (the token column, then the channel it makes)
    fixture.put_link(user, "qa-old", -3 * 86_400, false).await;
    fixture.put_link(user, "qa-live", 600, false).await;
    plant_after(&db, "telegram_link_tokens").await;
    must_fail!(
        "store_telegram_link",
        store.store_telegram_link(Uuid::new_v4(), user, "qa-new", expires)
    );
    must_fail!(
        "sweep_expired_telegram_links",
        store.sweep_expired_telegram_links(86_400, 100)
    );
    must_fail!(
        "redeem_telegram_link (the token update)",
        store.redeem_telegram_link(
            &["qa-live".to_string()],
            Uuid::new_v4(),
            r#"{"chat_id":"1"}"#
        )
    );
    unplant(&db, "telegram_link_tokens").await;
    assert_eq!(
        fixture.links().await.len(),
        2,
        "no token minted, none swept"
    );
    assert!(fixture.links().await.iter().all(|l| !l.used));
    // the channel the redemption makes fails after its row: the consumed token goes back too
    plant_after(&db, "notification_channels").await;
    let telegram = Uuid::new_v4();
    must_fail!(
        "redeem_telegram_link (the channel insert)",
        store.redeem_telegram_link(&["qa-live".to_string()], telegram, r#"{"chat_id":"1"}"#)
    );
    unplant(&db, "notification_channels").await;
    assert!(
        fixture.links().await.iter().all(|l| !l.used),
        "the token is unused"
    );
    assert!(
        fixture.channel(telegram).await.is_none(),
        "and no channel was made"
    );

    // the dead letter
    plant_after(&db, "notification_dead_letters").await;
    must_fail!(
        "record_dead_letter",
        store.record_dead_letter(
            user,
            r#"{"email":"qa@vezha.test"}"#,
            &DeadLetterRecord {
                incident_id: None,
                kind: "alert".into(),
                channel_type: "Email".into(),
                attempts: 3,
                error_class: "timeout".into(),
            },
            1000,
        )
    );
    unplant(&db, "notification_dead_letters").await;
    assert!(fixture.letters().await.is_empty());

    // the mail guard: the day slot (insert branch, then the update branch), the two send logs, the refund and the release
    let day = mail_guard_base_instant();
    plant_after(&db, "email_verification_daily_total").await;
    must_fail!("take_day_slot (insert)", mail.take_day_slot(day, 5));
    unplant(&db, "email_verification_daily_total").await;
    assert_eq!(
        mail_fixture.day_total(day).await,
        None,
        "no slot was stored"
    );
    mail_fixture.put_day(day, 2).await;
    plant_after(&db, "email_verification_daily_total").await;
    must_fail!("take_day_slot (update)", mail.take_day_slot(day, 5));
    must_fail!("release_day_slot (row)", mail.release_day_slot(day));
    unplant(&db, "email_verification_daily_total").await;
    assert_eq!(
        mail_fixture.day_total(day).await,
        Some(2),
        "the counter is as it was"
    );

    let address = SendKey::Address("c".repeat(64));
    let by_user = SendKey::User(mail_fixture.user().await);
    let t = mail_guard_base_instant();
    for key in [&address, &by_user] {
        plant_after(&db, "email_verification_sends").await;
        plant_after(&db, "email_verification_user_sends").await;
        must_fail!(
            "reserve_send (the first send: insert)",
            mail.reserve_send(key, t, 3, 10)
        );
        unplant(&db, "email_verification_sends").await;
        unplant(&db, "email_verification_user_sends").await;
        assert_eq!(mail_fixture.sends(key).await, None, "nothing reserved");
        mail_fixture.put_sends(key, vec![t], t).await;
        plant_after(&db, "email_verification_sends").await;
        plant_after(&db, "email_verification_user_sends").await;
        must_fail!(
            "reserve_send (a next send: update)",
            mail.reserve_send(key, datetime::plus_seconds(t, 5), 3, 10)
        );
        if let SendKey::User(user) = key {
            must_fail!("refund_user_send", mail.refund_user_send(*user, t));
        }
        unplant(&db, "email_verification_sends").await;
        unplant(&db, "email_verification_user_sends").await;
        assert_eq!(
            mail_fixture.sends(key).await,
            Some((vec![t], t)),
            "the log is as it was"
        );
    }
    let answered = ANSWERED_OK.lock().unwrap().clone();
    assert!(
        answered.is_empty(),
        "an error is the only answer for a write that failed after its first row; these answered Ok: {answered:#?}"
    );
}

/// What the `get_result` writes of the adapters that are already merged answer when the statement fails after its first row.
/// RECORDED (printed), not asserted: they are other slices' statements.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_merged_adapters_that_answer_from_a_get_result() {
    let db = FavoritesDb::create().await;
    let mcp_fixture = RealMcpFixture::connect(db.url()).await;
    let owner = McpFixture::user(&mcp_fixture).await;
    let cluster = McpFixture::cluster(&mcp_fixture, owner).await;
    let mcp = Arc::new(PgMcpStore::new(db.pool(4)));
    let metadata = r#"{"status":"started","tool":"read_file"}"#;
    let row = AuditRow {
        cluster_id: cluster,
        actor_id: owner,
        action: "McpCall",
        resource_type: "Cluster",
        resource_id: Some(cluster),
        status: "started",
        metadata_json: metadata,
        ip: None,
    };
    plant_after(&db, "audit_log").await;
    let answer = mcp.insert_audit_row(&row).await;
    unplant(&db, "audit_log").await;
    let stored = McpFixture::audit(&mcp_fixture, cluster).await.len();
    eprintln!(
        "McpStore::insert_audit_row under an AFTER-row error: {answer:?}, rows stored {stored} (the call is performed only when this is Ok)"
    );
    // S-RAW-12b (F-1 fixed): a statement the server rolled back at its COMMIT is an ERROR and stores nothing (it answered Ok before:
    // the write-ahead row of an MCP call, and the call ran with no audit row)
    assert!(
        answer.is_err(),
        "the write-ahead audit row answers Ok for a row the server rolled back: {answer:?}"
    );
    assert_eq!(stored, 0, "nothing was stored");

    // the same trigger on a `get_result` that is the LAST statement of an explicit transaction (the policy save, S9b): the COMMIT is
    // a statement of its own and its error is read, so it is an error (the trap is the autocommit write)
    let policy = vezha_adapter_postgres::PgNotificationPolicy::new(db.pool(2));
    let version = vezha_application::NotificationPolicyRepo::load_policy(&policy, cluster)
        .await
        .map(|stored| stored.version);
    plant_after(&db, "notification_policy_clusters").await;
    let saved = vezha_application::NotificationPolicyRepo::save_policy(
        &policy,
        cluster,
        &vezha_domain::notification_policy::PolicySet::routed(vec![]),
        version.as_ref().copied().unwrap_or(0),
        1_800_000_000,
    )
    .await;
    unplant(&db, "notification_policy_clusters").await;
    eprintln!(
        "PgNotificationPolicy::save_policy (get_result, last statement of a transaction) under a commit-time error: {saved:?}"
    );
    assert!(
        saved.is_err(),
        "a get_result inside an explicit transaction is covered by the COMMIT's own error: {saved:?}"
    );
}
