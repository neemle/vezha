//! The attempt limit of the join and reconnect codes, below the Enrollment service (VEZHA-165).
//!
//! `grpc_ingress_tests` proves the limit through the real Enrollment server (answers, rows, the
//! mint routes, the retry after a killed connection). What that tier cannot see is HOW MANY
//! guesses reach the comparison: every refusal answers alike, by design, and the service shares
//! one database connection, which would serialise even a read-then-write. So this module takes
//! the attempt itself, from many separate connections at once (what other replicas of the
//! service, or a pool, do), and looks at what it hands out; it also pins the constant, the
//! constant-time comparison and the log line.
//!
//! The plain tests need no database; the `#[ignore]`d ones need `VEZHA_TEST_DATABASE_URL`
//! (`rust-backend/TESTING.md`).

use super::*;
use crate::characterization::assert_clean_environment;
use crate::grpc_modes::{
    ENROLMENT_OTP_MAX_ATTEMPTS, EnrolmentAttempt, EnrolmentOtp, take_enrolment_otp_attempt,
    validate_join_otp, validate_reconnect_otp,
};
use crate::oidc_stub::SeedUser;
use crate::pg_test_harness::TestDb;

const GRPC_MODES_SOURCE: &str = crate::source_corpus::GRPC_MODES;

/// The part of `grpc_modes.rs` that validates an enrolment code (comments included).
fn validation_source() -> &'static str {
    let start = GRPC_MODES_SOURCE
        .find("async fn validate_enrolment_otp(")
        .expect("validate_enrolment_otp exists");
    let end = GRPC_MODES_SOURCE[start..]
        .find("async fn validate_join_otp(")
        .expect("validate_join_otp follows it")
        + start;
    &GRPC_MODES_SOURCE[start..end]
}

#[test]
fn the_limit_is_five_the_same_number_as_the_emailed_channel_code() {
    assert_eq!(ENROLMENT_OTP_MAX_ATTEMPTS, 5);
    assert_eq!(ENROLMENT_OTP_MAX_ATTEMPTS, EMAIL_VERIFY_MAX_ATTEMPTS);
}

#[test]
fn the_helper_that_compares_the_codes_is_the_constant_time_one() {
    // behaviour of the helper the enrolment path uses
    assert!(constant_time_eq(b"123456", b"123456"));
    assert!(constant_time_eq(b"", b""));
    assert!(!constant_time_eq(b"123456", b"123457"), "last byte");
    assert!(!constant_time_eq(b"123456", b"023456"), "first byte");
    assert!(!constant_time_eq(b"123456", b"12345"), "shorter");
    assert!(!constant_time_eq(b"123456", b"1234567"), "longer");
    assert!(!constant_time_eq(b"123456", b""), "empty");
    // and the enrolment path is wired to it: the stored code is never compared with `==`
    // (equality of strings stops at the first differing byte). This cannot be observed through
    // an answer, so the source is checked; the VEZHA-102 comparison has the same helper.
    let source = validation_source();
    assert!(
        source.contains("crate::constant_time_eq(saved_otp.as_bytes(), otp.as_bytes())"),
        "the stored code must be compared with constant_time_eq: {source}"
    );
    for plain in [
        "saved_otp ==",
        "== saved_otp",
        "saved_otp.eq",
        "== otp",
        "otp ==",
    ] {
        assert!(
            !source.contains(plain),
            "a plain comparison (`{plain}`) of an enrolment code crept back in: {source}"
        );
    }
}

const MAIN_SOURCE: &str = crate::source_corpus::MAIN;

/// QA (VEZHA-165): the previous test pins that the enrolment path CALLS `constant_time_eq`, but
/// a helper rewritten with an early exit on the first differing byte answers every case of that
/// test the same way and would have passed. Timing cannot be observed through an answer, so the
/// helper's source is pinned: the length check is the only `return`, the loop only accumulates,
/// and the verdict is read once at the end.
#[test]
fn the_constant_time_helper_has_no_early_exit_besides_its_length_check() {
    let start = MAIN_SOURCE
        .find("fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {")
        .expect("constant_time_eq exists in main.rs");
    let end = MAIN_SOURCE[start..].find("\n}\n").expect("the helper ends") + start;
    let body = &MAIN_SOURCE[start..end];
    assert_eq!(
        body.matches("return").count(),
        1,
        "only the length check may return early: {body}"
    );
    assert!(
        body.contains("diff |= x ^ y;"),
        "the loop must accumulate the difference: {body}"
    );
    assert!(
        !body.contains("break")
            && !body.contains("?;")
            && !body.contains(".all(")
            && !body.contains(".any("),
        "no short-circuit in the comparison: {body}"
    );
    assert!(
        body.trim_end().ends_with("diff == 0"),
        "the verdict must be read once, at the end: {body}"
    );
}

/// Two clusters, each with a server, an owner, and a stored code of each kind.
struct Codes {
    db: TestDb,
    clusters: [Uuid; 2],
    servers: [Uuid; 2],
}

impl Codes {
    async fn create() -> Codes {
        assert_clean_environment();
        let db = TestDb::create().await.expect("create the test database");
        let admin = connect_postgres(db.url(), "enrolment-otp-setup")
            .await
            .expect("connect");
        let owner = SeedUser::new("owner@vezha.test");
        owner.insert(&admin).await;
        let clusters = [Uuid::new_v4(), Uuid::new_v4()];
        let servers = [Uuid::new_v4(), Uuid::new_v4()];
        for (n, (cluster, server)) in clusters.iter().zip(&servers).enumerate() {
            admin
                .batch_execute(&format!(
                    "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{}', 'c{n}', 300);
                     INSERT INTO servers (id, cluster_id, name) VALUES ('{server}', '{cluster}', 's{n}');
                     INSERT INTO cluster_join_otps (cluster_id, otp, expires_at) VALUES ('{cluster}', '12345{n}', NOW() + interval '10 minutes');
                     INSERT INTO server_reconnect_otps (server_id, otp, expires_at) VALUES ('{server}', '54321{n}', NOW() + interval '10 minutes');",
                    owner.id
                ))
                .await
                .expect("seed the cluster, the server and their codes");
        }
        Codes {
            db,
            clusters,
            servers,
        }
    }

    fn subject(&self, kind: EnrolmentOtp, which: usize) -> Uuid {
        match kind {
            EnrolmentOtp::Join => self.clusters[which],
            EnrolmentOtp::Reconnect => self.servers[which],
        }
    }

    fn stored_code(&self, kind: EnrolmentOtp, which: usize) -> String {
        match kind {
            EnrolmentOtp::Join => format!("12345{which}"),
            EnrolmentOtp::Reconnect => format!("54321{which}"),
        }
    }

    async fn attempts(&self, kind: EnrolmentOtp, which: usize) -> i32 {
        let client = connect_postgres(self.db.url(), "enrolment-otp-probe")
            .await
            .expect("connect");
        let (table, column) = match kind {
            EnrolmentOtp::Join => ("cluster_join_otps", "cluster_id"),
            EnrolmentOtp::Reconnect => ("server_reconnect_otps", "server_id"),
        };
        client
            .query_one(
                &format!("SELECT attempts FROM {table} WHERE {column} = $1"),
                &[&self.subject(kind, which)],
            )
            .await
            .expect("the stored code")
            .get(0)
    }
}

/// The attempt itself, from forty separate connections at once, for each kind: exactly five are
/// given the stored code to compare, the other thirty-five are refused without a comparison.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn forty_attempts_from_forty_connections_are_given_the_code_to_compare_exactly_five_times() {
    let _turn = crate::pg_test_harness::BULK_CONNECTIONS.lock().await;
    let codes = Codes::create().await;
    for kind in [EnrolmentOtp::Join, EnrolmentOtp::Reconnect] {
        let subject = codes.subject(kind, 0);
        let mut clients = Vec::new();
        for n in 0..40 {
            clients.push(
                connect_postgres(codes.db.url(), &format!("attempt-race-{n}"))
                    .await
                    .expect("connect"),
            );
        }
        let barrier = Arc::new(tokio::sync::Barrier::new(clients.len()));
        let tasks: Vec<_> = clients
            .into_iter()
            .map(|client| {
                let barrier = barrier.clone();
                tokio::spawn(async move {
                    barrier.wait().await;
                    take_enrolment_otp_attempt(&client, kind, subject, crate::datetime::now(), 60)
                        .await
                        .map_err(|status| format!("{status:?}"))
                })
            })
            .collect();
        let (mut given, mut refused) = (Vec::new(), 0);
        for task in tasks {
            match task.await.unwrap().expect("the statement runs") {
                EnrolmentAttempt::Compare(code, attempts) => given.push((code, attempts)),
                EnrolmentAttempt::Refused => refused += 1,
            }
        }
        assert_eq!(
            given.len(),
            5,
            "{kind:?}: the limit is exact, not approximate"
        );
        assert_eq!(refused, 35, "{kind:?}");
        let mut counts: Vec<i32> = given.iter().map(|(_, n)| *n).collect();
        counts.sort_unstable();
        assert_eq!(
            counts,
            [1, 2, 3, 4, 5],
            "{kind:?}: every taken attempt saw its own count"
        );
        assert!(
            given
                .iter()
                .all(|(code, _)| *code == codes.stored_code(kind, 0)),
            "{kind:?}: the code handed out is the stored one"
        );
        assert_eq!(codes.attempts(kind, 0).await, 5, "{kind:?}");
        // another subject's code is untouched by this lock-out
        assert_eq!(codes.attempts(kind, 1).await, 0, "{kind:?}");
    }
}

/// The mint routes re-arm the row (`attempts = 0`, a new code) while guesses are being taken on
/// it: under READ COMMITTED a guess that waited on the row lock must re-check `attempts < 5`
/// against the re-armed row, and the code it is given must be the code of the row it counted
/// on. Sixty re-arms (each with its own code, using the statement of the mint routes) race
/// sixteen connections that take attempts in a loop; no code may ever be handed out for
/// comparison more than five times, and the last code, with nothing left to reset it, exactly
/// five.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_code_is_never_given_out_more_than_five_times_while_a_mint_keeps_resetting_it() {
    let _turn = crate::pg_test_harness::BULK_CONNECTIONS.lock().await;
    let codes = Codes::create().await;
    for kind in [EnrolmentOtp::Join, EnrolmentOtp::Reconnect] {
        let subject = codes.subject(kind, 0);
        let rearm_sql = match kind {
            EnrolmentOtp::Join => {
                "INSERT INTO cluster_join_otps (cluster_id, otp, expires_at) VALUES ($1, $2, NOW() + interval '10 minutes') \
                 ON CONFLICT (cluster_id) DO UPDATE SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0, last_attempt_at = NULL"
            }
            EnrolmentOtp::Reconnect => {
                "INSERT INTO server_reconnect_otps (server_id, otp, expires_at) VALUES ($1, $2, NOW() + interval '10 minutes') \
                 ON CONFLICT (server_id) DO UPDATE SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0, last_attempt_at = NULL"
            }
        };
        let admin = connect_postgres(codes.db.url(), "rearm-race-setup")
            .await
            .expect("connect");
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut guessers = Vec::new();
        for n in 0..16 {
            let client = connect_postgres(codes.db.url(), &format!("rearm-race-{n}"))
                .await
                .expect("connect");
            let stop = stop.clone();
            guessers.push(tokio::spawn(async move {
                let mut given = Vec::new();
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    if let EnrolmentAttempt::Compare(code, _) = take_enrolment_otp_attempt(
                        &client,
                        kind,
                        subject,
                        crate::datetime::now(),
                        600,
                    )
                    .await
                    .expect("the statement runs")
                    {
                        given.push(code);
                    }
                }
                given
            }));
        }
        for epoch in 1..=60 {
            tokio::time::sleep(StdDuration::from_millis(3)).await;
            admin
                .execute(rearm_sql, &[&subject, &format!("epoch-{epoch}")])
                .await
                .expect("store the code");
        }
        tokio::time::sleep(StdDuration::from_millis(300)).await;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let mut per_code = HashMap::<String, usize>::new();
        for guesser in guessers {
            for code in guesser.await.unwrap() {
                *per_code.entry(code).or_default() += 1;
            }
        }
        let worst = per_code.iter().max_by_key(|(_, n)| **n).unwrap();
        assert!(
            *worst.1 <= 5,
            "{kind:?}: {} was given out {} times",
            worst.0,
            worst.1
        );
        assert_eq!(per_code.get("epoch-60"), Some(&5), "{kind:?}");
        assert!(
            per_code.values().sum::<usize>() > 5,
            "{kind:?}: the re-arms handed out more codes than one lock-out allows: {per_code:?}"
        );
    }
}

/// Collects what is logged at warn level or above.
#[derive(Clone, Default)]
pub(crate) struct LogBuffer(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
    type Writer = LogBuffer;
    fn make_writer(&'a self) -> LogBuffer {
        self.clone()
    }
}

impl LogBuffer {
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

static WARNINGS: std::sync::OnceLock<LogBuffer> = std::sync::OnceLock::new();

/// The process-wide capture of every warning (installed once, before the first event that
/// matters). A capture scoped to the thread (`tracing::subscriber::set_default`) loses events
/// when other tests, on other threads, reach the same `warn!` call site at the same time (the
/// call site's cached interest is decided against the subscribers that exist at that moment):
/// it passed quiet and failed under load (found by the flake analysis of VEZHA-165). A process-wide
/// capture sees every event, so a test reads only the lines that name ITS subject, a UUID no
/// other test uses. Nothing in the test process installs a global subscriber (`init_tracing`
/// runs only in `main`).
pub(crate) fn capture_warnings() -> &'static LogBuffer {
    WARNINGS.get_or_init(|| {
        let buffer = LogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buffer.clone())
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::WARN)
            .finish();
        tracing::subscriber::set_global_default(subscriber)
            .expect("no other global tracing subscriber in the test process");
        buffer
    })
}

/// The warnings logged so far that name `subject`.
fn warnings_about(subject: Uuid) -> String {
    let subject = subject.to_string();
    capture_warnings()
        .text()
        .lines()
        .filter(|line| line.contains(&subject))
        .collect::<Vec<_>>()
        .join("\n")
}

/// A code that is used up by wrong guesses is logged ONCE at warn (the guess that used it up),
/// with the subject and the count and never the submitted or the stored code; a lock-out that
/// goes on, and a code redeemed by the right guess as its fifth attempt, log nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_warning_for_a_used_up_code_names_the_subject_and_never_a_code() {
    capture_warnings();
    let codes = Codes::create().await;
    let client = connect_postgres(codes.db.url(), "warn-probe")
        .await
        .expect("connect");
    let wrong = [
        "171717", "282828", "393939", "404040", "515151", "626262", "737373",
    ];
    for kind in [EnrolmentOtp::Join, EnrolmentOtp::Reconnect] {
        let subject = codes.subject(kind, 0);
        let stored = codes.stored_code(kind, 0);
        for guess in &wrong[..4] {
            assert!(!validate(&client, kind, subject, guess).await);
        }
        assert_eq!(
            warnings_about(subject),
            "",
            "{kind:?}: four wrong guesses log nothing"
        );
        assert!(
            !validate(&client, kind, subject, wrong[4]).await,
            "the fifth, wrong, guess"
        );
        let text = warnings_about(subject);
        assert_eq!(
            text.lines().count(),
            1,
            "{kind:?}: exactly one warning: {text}"
        );
        assert!(text.contains("WARN"), "{text}");
        assert!(text.contains(&subject.to_string()), "{kind:?}: {text}");
        assert!(text.contains("attempts=5"), "{kind:?}: {text}");
        assert!(
            text.contains("locked until the cooldown ends"),
            "{kind:?}: the 6-digit code keeps its cooldown text: {text}"
        );
        assert!(text.contains(&format!("{kind:?}")), "{kind:?}: {text}");
        // a code is six digits and a UUID is hex: the subject is taken out first so that a
        // digit run inside the id cannot be mistaken for a code
        let without_subject = text.replace(&subject.to_string(), "<subject>");
        for code in wrong.iter().copied().chain([stored.as_str()]) {
            assert!(
                !without_subject.contains(code),
                "{kind:?}: the code {code} was logged: {text}"
            );
        }
        // the lock-out goes on: no more warnings, for a wrong or for the right code
        assert!(!validate(&client, kind, subject, wrong[5]).await);
        assert!(
            !validate(&client, kind, subject, &stored).await,
            "the right code is locked out"
        );
        assert_eq!(
            warnings_about(subject),
            text,
            "{kind:?}: nothing more is logged"
        );

        // a code redeemed by the right guess as its fifth attempt logs nothing
        let subject = codes.subject(kind, 1);
        let stored = codes.stored_code(kind, 1);
        for guess in &wrong[..4] {
            assert!(!validate(&client, kind, subject, guess).await);
        }
        assert!(
            validate(&client, kind, subject, &stored).await,
            "{kind:?}: the right code as the fifth attempt"
        );
        assert_eq!(warnings_about(subject), "", "{kind:?}");
    }
}

/// VEZHA-233 QA-fix: the warning of a used-up code tells the truth for each format. A 6-digit code
/// still stored is locked until the cooldown ends; a code of the new format has NO cooldown, so
/// the text must not promise one: it is dead until a new code is made or it expires.
#[test]
fn the_used_up_warning_says_what_ends_the_lock_for_each_format() {
    use crate::grpc_modes::used_up_warning;
    let legacy = used_up_warning("123456");
    assert!(
        legacy.contains("locked until the cooldown ends"),
        "{legacy}"
    );
    assert!(legacy.contains("a new code is made"), "{legacy}");
    for new_format in ["ABCDEFGHJKMN", "0123456789AB"] {
        let text = used_up_warning(new_format);
        assert!(
            text.contains("dead until a new code is made or it expires"),
            "{text}"
        );
        assert!(
            !text.contains("cooldown"),
            "no cooldown is promised: {text}"
        );
    }
    // and the validation logs THROUGH the function, not a literal that can drift from it
    assert!(
        validation_source().contains("used_up_warning(&saved_otp)"),
        "the warning must come from used_up_warning"
    );
}

/// The same through the real validation and the log: a code of the new format used up by its
/// 1000th wrong guess logs the text without a cooldown, once, and never the code.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_warning_for_a_used_up_new_format_code_promises_no_cooldown() {
    capture_warnings();
    let codes = Codes::create().await;
    let client = connect_postgres(codes.db.url(), "warn-probe-new")
        .await
        .expect("connect");
    for kind in [EnrolmentOtp::Join, EnrolmentOtp::Reconnect] {
        let subject = codes.subject(kind, 0);
        let (table, column) = match kind {
            EnrolmentOtp::Join => ("cluster_join_otps", "cluster_id"),
            EnrolmentOtp::Reconnect => ("server_reconnect_otps", "server_id"),
        };
        // a new-format code that has taken 999 guesses: the next wrong one uses it up
        client
            .execute(
                &format!(
                    "UPDATE {table} SET otp = 'ABCDEFGHJKMN', attempts = 999 WHERE {column} = $1"
                ),
                &[&subject],
            )
            .await
            .expect("store a new-format code");
        assert!(!validate(&client, kind, subject, "0000-0000-0000").await);
        let text = warnings_about(subject);
        assert_eq!(text.lines().count(), 1, "{kind:?}: one warning: {text}");
        assert!(
            text.contains("dead until a new code is made or it expires"),
            "{kind:?}: {text}"
        );
        assert!(!text.contains("cooldown ends"), "{kind:?}: {text}");
        assert!(
            !text.contains("ABCDEFGHJKMN"),
            "{kind:?}: the code is never logged: {text}"
        );
    }
}

/// TL review of VEZHA-233: the limit that decides whether a wrong guess used the code up comes from
/// the STORED code (as it does in the statement), never from the length of what was typed. A
/// guess of another length than the code (6 digits at a 12-character code, 12 characters at a
/// 6-digit code) is a wrong guess like any other: the new-format code is not "used up" at its 5th
/// guess because the guess had 6 digits, and the old-format code still logs its fifth.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_limit_of_the_used_up_warning_comes_from_the_stored_code_not_from_the_typed_length() {
    capture_warnings();
    let codes = Codes::create().await;
    let client = connect_postgres(codes.db.url(), "warn-probe-typed-length")
        .await
        .expect("connect");
    for kind in [EnrolmentOtp::Join, EnrolmentOtp::Reconnect] {
        let (table, column) = match kind {
            EnrolmentOtp::Join => ("cluster_join_otps", "cluster_id"),
            EnrolmentOtp::Reconnect => ("server_reconnect_otps", "server_id"),
        };
        // new format with 5 guesses taken: the 6th, typed with six digits, uses nothing up
        let fresh = codes.subject(kind, 0);
        client
            .execute(
                &format!(
                    "UPDATE {table} SET otp = 'ABCDEFGHJKMN', attempts = 5 WHERE {column} = $1"
                ),
                &[&fresh],
            )
            .await
            .expect("store a new-format code");
        assert!(!validate(&client, kind, fresh, "123456").await);
        assert_eq!(
            warnings_about(fresh),
            "",
            "{kind:?}: a 12-character code at its 6th guess is not used up, whatever was typed"
        );
        // the same code at 999: a six-digit wrong guess is its 1000th and is the one that is logged
        client
            .execute(
                &format!("UPDATE {table} SET attempts = 999 WHERE {column} = $1"),
                &[&fresh],
            )
            .await
            .expect("take it to 999");
        assert!(!validate(&client, kind, fresh, "123456").await);
        let text = warnings_about(fresh);
        assert_eq!(text.lines().count(), 1, "{kind:?}: one warning: {text}");
        assert!(
            text.contains("dead until a new code is made"),
            "{kind:?}: {text}"
        );

        // old format with 4 guesses taken: a wrong guess typed with 12 characters is its 5th
        let old = codes.subject(kind, 1);
        client
            .execute(
                &format!("UPDATE {table} SET otp = '654321', attempts = 4 WHERE {column} = $1"),
                &[&old],
            )
            .await
            .expect("store a legacy code");
        assert!(!validate(&client, kind, old, "ABCDEFGHJKMN").await);
        let text = warnings_about(old);
        assert_eq!(text.lines().count(), 1, "{kind:?}: one warning: {text}");
        assert!(
            text.contains("locked until the cooldown ends"),
            "{kind:?}: the 6-digit code keeps its cooldown text: {text}"
        );
    }
}

async fn validate(
    client: &tokio_postgres::Client,
    kind: EnrolmentOtp,
    subject: Uuid,
    code: &str,
) -> bool {
    match kind {
        EnrolmentOtp::Join => {
            validate_join_otp(client, subject, code, crate::datetime::now(), 60).await
        }
        EnrolmentOtp::Reconnect => {
            validate_reconnect_otp(client, subject, code, crate::datetime::now(), 60).await
        }
    }
    .expect("the statement runs")
}
