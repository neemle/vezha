//! VEZHA-29 S-RAW-11b QA: the session CUT at EVERY round trip of every unit and call of the accounts and licences adapters. Database tier
//! (`#[ignore]`d: it needs `VEZHA_TEST_DATABASE_URL`).
//!
//! The S-RAW-11 QA killed the session with a trigger, which can only stand on a DML statement. This test stands in front of the server
//! (a protocol-level relay of its own) and cuts the connection at the N-th round trip (a `Sync` or a simple `Query` of the frontend) of
//! the call, for N = 1, 2, 3, ... until the call runs to its end untouched: so the advisory lock, `SET LOCAL`, `set_config`, the plain
//! reads, every DML statement, the read back and `COMMIT` are all cut, and nothing is skipped because no trigger can stand there.
//!
//! * BEFORE: the N-th round trip is dropped before it reaches the server (the connection is closed): the call must be an ERROR (never an
//!   answer: not `None`, not a refusal, not a value) and the database must be exactly as it was (a digest of every table the call may
//!   write).
//! * AFTER: the N-th round trip is delivered and the answer is lost: the call must be an error or the success shape, and the database
//!   is either exactly as it was or exactly as the untouched call leaves it, never in between (atomicity).
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use common::NEEDS_DATABASE;
use common::accounts_db::RealAccountFixture;
use common::favorites_db::FavoritesDb;
use common::licences_db::RealLicenceFixture;
use diesel::QueryableByName;
use diesel::sql_types::Text;
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;
use vezha_adapter_postgres::{PgAccounts, PgLicences, PgPool};
use vezha_application::accounts::Accounts;
use vezha_application::licences::{
    AssignLicence, IssueLicence, Licences, NewLicence,
};
use vezha_application::testing::{
    AccountFixture, AccountSpec, LicenceFixture, LifecycleLicenceSpec, day_after,
};
use vezha_domain::datetime::Day;
use vezha_domain::entities::User;

struct CutState {
    /// `0`: relay everything. Otherwise the 1-based number of the round trip to cut.
    target: AtomicUsize,
    after: AtomicBool,
    seen: AtomicUsize,
    fired: AtomicBool,
}

/// A protocol-level relay to the server that cuts the connection at the N-th round trip of the client.
struct Cutter {
    url: String,
    state: Arc<CutState>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Cutter {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// `(url with the endpoint's address, upstream host:port)`.
fn split(url: &str, endpoint: std::net::SocketAddr) -> (String, String) {
    let (scheme, rest) = url.split_once("://").expect("a postgres:// URL");
    let (authority, path) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, ""),
    };
    let (userinfo, upstream) = match authority.rfind('@') {
        Some(at) => (&authority[..=at], &authority[at + 1..]),
        None => ("", authority),
    };
    (
        format!("{scheme}://{userinfo}{endpoint}{path}"),
        upstream.to_string(),
    )
}

impl Cutter {
    async fn start(database_url: &str) -> Cutter {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (url, upstream) = split(database_url, addr);
        let state = Arc::new(CutState {
            target: AtomicUsize::new(0),
            after: AtomicBool::new(false),
            seen: AtomicUsize::new(0),
            fired: AtomicBool::new(false),
        });
        let st = state.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((client, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(relay(client, upstream.clone(), st.clone()));
            }
        });
        Cutter { url, state, task }
    }

    fn arm(&self, n: usize, after: bool) {
        self.state.seen.store(0, Ordering::SeqCst);
        self.state.fired.store(false, Ordering::SeqCst);
        self.state.after.store(after, Ordering::SeqCst);
        self.state.target.store(n, Ordering::SeqCst);
    }

    fn disarm(&self) {
        self.state.target.store(0, Ordering::SeqCst);
    }

    fn fired(&self) -> bool {
        self.state.fired.load(Ordering::SeqCst)
    }
}

async fn relay(client: TcpStream, upstream: String, st: Arc<CutState>) {
    let Ok(server) = TcpStream::connect(&upstream).await else {
        return;
    };
    let (mut cr, mut cw) = client.into_split();
    let (mut sr, mut sw) = server.into_split();
    let kill = Arc::new(tokio::sync::Notify::new());
    let kill_s2c = kill.clone();
    let s2c = tokio::spawn(async move {
        let mut buf = vec![0u8; 16384];
        loop {
            tokio::select! {
                _ = kill_s2c.notified() => break,
                read = sr.read(&mut buf) => match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => { if cw.write_all(&buf[..n]).await.is_err() { break; } }
                }
            }
        }
        let _ = cw.shutdown().await;
    });
    let mut startup_done = false;
    let mut pending: Vec<u8> = Vec::new();
    let mut tmp = vec![0u8; 16384];
    'outer: loop {
        let n = match cr.read(&mut tmp).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        pending.extend_from_slice(&tmp[..n]);
        loop {
            let total = if startup_done {
                if pending.len() < 5 {
                    break;
                }
                u32::from_be_bytes([pending[1], pending[2], pending[3], pending[4]]) as usize + 1
            } else {
                if pending.len() < 4 {
                    break;
                }
                u32::from_be_bytes([pending[0], pending[1], pending[2], pending[3]]) as usize
            };
            if pending.len() < total {
                break;
            }
            let message: Vec<u8> = pending.drain(..total).collect();
            let mut boundary = false;
            if startup_done {
                boundary = message[0] == b'S' || message[0] == b'Q';
            } else if message.len() >= 8
                && u32::from_be_bytes([message[4], message[5], message[6], message[7]]) == 196_608
            {
                startup_done = true;
            }
            let target = st.target.load(Ordering::SeqCst);
            if boundary && target != 0 {
                let seen = st.seen.fetch_add(1, Ordering::SeqCst) + 1;
                if seen == target {
                    st.fired.store(true, Ordering::SeqCst);
                    if st.after.load(Ordering::SeqCst) {
                        // delivered, answer lost: the client is cut at once, the server is given time to finish what it was sent
                        let _ = sw.write_all(&message).await;
                        let _ = sw.flush().await;
                        kill.notify_one();
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    } else {
                        kill.notify_one();
                    }
                    break 'outer;
                }
            }
            if sw.write_all(&message).await.is_err() {
                break 'outer;
            }
        }
    }
    kill.notify_one();
    let _ = sw.shutdown().await;
    let _ = s2c.await;
}

#[derive(QueryableByName)]
struct One {
    #[diesel(sql_type = Text)]
    v: String,
}

async fn text(conn: &mut AsyncPgConnection, sql: &str) -> String {
    let rows: Vec<One> = diesel::sql_query(sql).load(conn).await.expect("probe");
    rows.into_iter().next().map(|r| r.v).unwrap_or_default()
}

/// Waits until no session of the database but the probe is busy (the cut sessions end by themselves).
async fn quiet(probe: &mut AsyncPgConnection) {
    for _ in 0..500 {
        let busy = text(
            probe,
            "SELECT count(*)::text AS v FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() \
             AND backend_type = 'client backend' AND state <> 'idle'",
        )
        .await;
        if busy == "0" {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("a session of the cut call did not end");
}

/// What every unit of the two ports may write, as a digest.
const DIGEST: &str = "SELECT md5( \
    coalesce((SELECT string_agg(t::text, '|' ORDER BY t::text) FROM licenses t), '') || '#' || \
    coalesce((SELECT string_agg(t::text, '|' ORDER BY t::text) FROM server_license_assignments t), '') || '#' || \
    coalesce((SELECT string_agg(t::text, '|' ORDER BY t::text) FROM audit_log t), '') || '#' || \
    coalesce((SELECT string_agg(id::text || ingest_mode, '|' ORDER BY id) FROM servers), '') || '#' || \
    coalesce((SELECT string_agg(t::text, '|' ORDER BY t::text) FROM app_users t), '') || '#' || \
    coalesce((SELECT string_agg(t::text, '|' ORDER BY t::text) FROM cluster_members t), '') || '#' || \
    coalesce((SELECT string_agg(t::text, '|' ORDER BY t::text) FROM cluster_invitations t), '')) AS v";

/// The counts that tell what a call did.
const COUNTS: &str = "SELECT concat_ws('/', \
    (SELECT count(*) FROM licenses), (SELECT count(*) FROM licenses WHERE paused_at IS NOT NULL), \
    (SELECT count(*) FROM licenses WHERE cancelled_at IS NOT NULL), (SELECT count(*) FROM licenses WHERE deleted_at IS NOT NULL), \
    (SELECT count(*) FROM server_license_assignments), (SELECT count(*) FROM server_license_assignments WHERE deactivated_at IS NULL), \
    (SELECT count(*) FROM audit_log), (SELECT count(*) FROM app_users), (SELECT count(*) FROM app_users WHERE is_admin), \
    (SELECT count(*) FROM cluster_members), (SELECT count(*) FROM cluster_invitations)) AS v";

fn delta(before: &str, after: &str) -> Vec<i64> {
    let parse = |s: &str| -> Vec<i64> { s.split('/').map(|n| n.parse().unwrap_or(-1)).collect() };
    parse(after)
        .into_iter()
        .zip(parse(before))
        .map(|(a, b)| a - b)
        .collect()
}

#[derive(Clone, Copy, Debug)]
enum Case {
    Create,
    Pause,
    Unpause,
    Cancel,
    Delete,
    Issue,
    Assign,
    ProvisionNew,
    ProvisionExisting,
    SetAdminFlag,
    Accept,
    ByEmail,
    ById,
    Legacy,
    Assignments,
    CancellationState,
    Log,
}

const CASES: &[Case] = &[
    Case::Create,
    Case::Pause,
    Case::Unpause,
    Case::Cancel,
    Case::Delete,
    Case::Issue,
    Case::Assign,
    Case::ProvisionNew,
    Case::ProvisionExisting,
    Case::SetAdminFlag,
    Case::Accept,
    Case::ByEmail,
    Case::ById,
    Case::Legacy,
    Case::Assignments,
    Case::CancellationState,
    Case::Log,
];

fn new_user(email: &str) -> User {
    User {
        id: Uuid::new_v4(),
        email: email.to_string(),
        password: "oidc:x".into(),
        name: "N".into(),
        is_admin: false,
        created_at: vezha_domain::datetime::from_unix(1_798_761_600, 0).expect("an instant"),
        license_level: "Total".into(),
        license_expires_at: None,
        platform_paused: false,
        ip_mismatch_policy: "Allow".into(),
        blocked_at: None,
        deleted_at: None,
    }
}

fn pool(url: &str) -> PgPool {
    // ONE connection per pool: the warmed connection is the one the call uses (no connect of its own inside the counted round trips), and no
    // verify round trip is made when it is handed out
    let mut config = common::config(url, 1);
    config.verify_idle_after = Duration::from_secs(3600);
    PgPool::build(&config).expect("a pool")
}

const LEGACY_TABLES: &str = "\
    CREATE TABLE IF NOT EXISTS customers (id uuid PRIMARY KEY, license_level text NOT NULL, license_expires_at timestamptz, platform_paused boolean NOT NULL DEFAULT false); \
    CREATE TABLE IF NOT EXISTS users (id uuid PRIMARY KEY, customer_id uuid NOT NULL, email text, password_hash text NOT NULL, name text NOT NULL, is_platform_admin boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now()); \
    INSERT INTO customers VALUES ('00000000-0000-4000-8000-000000000001', 'Level360', NULL, false) ON CONFLICT DO NOTHING; \
    INSERT INTO users VALUES ('00000000-0000-4000-8000-0000000000a1', '00000000-0000-4000-8000-000000000001', 'legacy.cut@sraw11b.test', 'h', 'Legacy', true, now()) ON CONFLICT DO NOTHING";

/// One iteration: seed, arm, call. The answer is a text (`ok:...` or `err:...`) so that every case compares the same way.
async fn once(
    db: &FavoritesDb,
    case: Case,
    cut: Option<(usize, bool)>,
) -> (String, String, String, String, bool) {
    let lic_fx = RealLicenceFixture::connect(db.url()).await;
    let acc_fx = RealAccountFixture::connect(db.url()).await;
    let cutter = Cutter::start(db.url()).await;
    let accounts = PgAccounts::new(pool(&cutter.url), pool(&cutter.url));
    let licences = PgLicences::new(pool(&cutter.url));
    // warm every pool the case uses (a harmless read each), so that the counted round trips are the call's own
    let _ = accounts.by_id(Uuid::new_v4()).await;
    let _ = accounts.legacy_by_email("warm@sraw11b.test").await;
    let _ = licences.cancellation_state(Uuid::new_v4()).await;
    // seed (on the fixtures' own connections)
    let (admin, customer) = (lic_fx.account().await, lic_fx.account().await);
    let server = lic_fx.server().await;
    let held = lic_fx.licence(LifecycleLicenceSpec::in_force(customer)).await;
    lic_fx.assignment(server.server, held, -1, None).await;
    let spare = lic_fx.licence(LifecycleLicenceSpec::in_force(customer)).await;
    let paused = {
        let mut spec = LifecycleLicenceSpec::in_force(customer);
        spec.paused = true;
        lic_fx.licence(spec).await
    };
    let today: Day = lic_fx.today().await;
    let email = format!("{}@cut.test", Uuid::new_v4());
    let existing = acc_fx.account(AccountSpec::live(&email)).await;
    let invited_email = format!("{}@inv.test", Uuid::new_v4());
    let invited = acc_fx.account(AccountSpec::live(&invited_email)).await;
    let cluster = acc_fx.cluster().await;
    acc_fx.invite(cluster, &invited_email, "Admin").await;
    let mut probe = db.connection().await;
    quiet(&mut probe).await;
    let digest_before = text(&mut probe, DIGEST).await;
    let counts_before = text(&mut probe, COUNTS).await;
    match cut {
        Some((n, after)) => cutter.arm(n, after),
        None => cutter.disarm(),
    }
    let answer: String = match case {
        Case::Create => licences
            .create(&NewLicence {
                customer,
                level: "Total".into(),
                start: Some(today),
                duration_months: 1,
                created_by: admin,
                id: Uuid::new_v4(),
            })
            .await
            .map(|_| "ok".to_string())
            .map_err(|e| e.to_string())
            .unwrap_or_else(|e| format!("err:{e}")),
        Case::Pause => licences
            .pause(spare, "qa")
            .await
            .map(|_| "ok".to_string())
            .unwrap_or_else(|e| format!("err:{e}")),
        Case::Unpause => licences
            .unpause(paused)
            .await
            .map(|_| "ok".to_string())
            .unwrap_or_else(|e| format!("err:{e}")),
        Case::Cancel => licences
            .cancel(held, "qa", None)
            .await
            .map(|_| "ok".to_string())
            .unwrap_or_else(|e| format!("err:{e}")),
        Case::Delete => licences
            .delete(held)
            .await
            .map(|_| "ok".to_string())
            .unwrap_or_else(|e| format!("err:{e}")),
        Case::Issue => licences
            .issue(&IssueLicence {
                server_id: server.server,
                licence_id: Uuid::new_v4(),
                customer,
                level: "Total".to_string(),
                start: today,
                duration_months: 1,
                end: day_after(today, 30),
                admin,
                assignment_id: Uuid::new_v4(),
                ip: None,
            })
            .await
            .map(|_| "ok".to_string())
            .unwrap_or_else(|e| format!("err:{e}")),
        Case::Assign => licences
            .assign(&AssignLicence {
                server_id: server.server,
                licence_id: spare,
                assignment_id: Uuid::new_v4(),
                caller: admin,
                ip: None,
            })
            .await
            .map(|_| "ok".to_string())
            .unwrap_or_else(|e| format!("err:{e}")),
        Case::ProvisionNew => accounts
            .provision(&new_user(&format!("{}@prov.test", Uuid::new_v4())))
            .await
            .map(|row| format!("ok:{}", row.is_some()))
            .unwrap_or_else(|e| format!("err:{}", e.error)),
        Case::ProvisionExisting => accounts
            .provision(&new_user(&email))
            .await
            .map(|row| format!("ok:{}", row.is_some()))
            .unwrap_or_else(|e| format!("err:{}", e.error)),
        Case::SetAdminFlag => accounts
            .set_admin_flag(existing, true)
            .await
            .map(|()| "ok".to_string())
            .unwrap_or_else(|e| format!("err:{e}")),
        Case::Accept => accounts
            .accept_invitations(invited, &invited_email)
            .await
            .map(|granted| format!("ok:{}", granted.len()))
            .unwrap_or_else(|e| format!("err:{:?}", e.sqlstate)),
        Case::ByEmail => accounts
            .by_email(&email)
            .await
            .map(|row| format!("ok:{}", row.map(|u| u.id == existing).unwrap_or(false)))
            .unwrap_or_else(|e| format!("err:{e}")),
        Case::ById => accounts
            .by_id(existing)
            .await
            .map(|row| format!("ok:{}", row.map(|u| u.id == existing).unwrap_or(false)))
            .unwrap_or_else(|e| format!("err:{e}")),
        Case::Legacy => accounts
            .legacy_by_email("legacy.cut@sraw11b.test")
            .await
            .map(|row| format!("ok:{}", row.map(|u| u.is_admin).unwrap_or(false)))
            .unwrap_or_else(|e| format!("err:{e}")),
        Case::Assignments => licences
            .assignments(server.server)
            .await
            .map(|rows| format!("ok:{}", rows.len()))
            .unwrap_or_else(|e| format!("err:{e}")),
        Case::CancellationState => licences
            .cancellation_state(held)
            .await
            .map(|s| format!("ok:{}", s.is_some()))
            .unwrap_or_else(|e| format!("err:{e}")),
        // (the legacy daily log: the probe of the table and, when it is there, the rows; on the baseline the table is absent and the
        // answer is the empty list, so a probe that is cut must NOT read as "no table")
        Case::Log => licences
            .log(server.server, None, None)
            .await
            .map(|rows| format!("ok:{}", rows.len()))
            .unwrap_or_else(|e| format!("err:{e}")),
    };
    let fired = cutter.fired();
    cutter.disarm();
    quiet(&mut probe).await;
    let digest_after = text(&mut probe, DIGEST).await;
    let counts_after = text(&mut probe, COUNTS).await;
    let d = delta(&counts_before, &counts_after);
    (
        answer,
        digest_before,
        digest_after,
        format!("{d:?}"),
        fired,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb_a_session_cut_at_every_round_trip_of_every_call_is_an_error_and_atomic() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    conn.batch_execute(LEGACY_TABLES).await.expect("legacy");
    let mut total_cuts = 0usize;
    let mut failures: Vec<String> = Vec::new();
    // QB_CASES=Log,Issue runs only those cases (the plants of the QA run the one they need); unset: all
    let only: Option<Vec<String>> = std::env::var("QB_CASES")
        .ok()
        .map(|v| v.split(',').map(|s| s.trim().to_string()).collect());
    for case in CASES {
        if let Some(only) = &only {
            if !only.contains(&format!("{case:?}")) {
                continue;
            }
        }
        // the control: the untouched call, and the shape it leaves
        let (control_answer, _, _, success_delta, fired) = once(&db, *case, None).await;
        assert!(!fired);
        assert!(
            control_answer.starts_with("ok"),
            "{case:?}: the untouched call must succeed: {control_answer}"
        );
        let mut round_trips = 0usize;
        for after in [false, true] {
            for n in 1..=90usize {
                let (answer, before, after_digest, got_delta, fired) =
                    once(&db, *case, Some((n, after))).await;
                if !fired {
                    // the call ran to its end with the cut beyond its last round trip
                    assert!(
                        answer.starts_with("ok"),
                        "{case:?} after={after} n={n}: no cut fired and the call failed: {answer}"
                    );
                    round_trips = round_trips.max(n - 1);
                    break;
                }
                total_cuts += 1;
                if !after {
                    if answer.starts_with("ok") {
                        failures.push(format!(
                            "{case:?} cut BEFORE round trip {n}: ANSWERED {answer} (a fail-open)"
                        ));
                    }
                    // by design (and as the old code was): `provision` is TWO autocommit statements, the upsert and the read-back of the
                    // row; a cut at the read-back (round trip 3 and later) is an error AFTER the upsert committed
                    let by_design = matches!(case, Case::ProvisionNew | Case::ProvisionExisting) && n >= 3;
                    if before != after_digest && !by_design {
                        failures.push(format!(
                            "{case:?} cut BEFORE round trip {n}: the database changed ({got_delta}) although the call failed"
                        ));
                    }
                } else {
                    let unchanged = before == after_digest;
                    let whole = got_delta == success_delta;
                    if answer.starts_with("ok") && !whole {
                        failures.push(format!(
                            "{case:?} cut AFTER round trip {n}: ANSWERED {answer} with a shape {got_delta} that is not the success shape {success_delta}"
                        ));
                    }
                    if !unchanged && !whole {
                        failures.push(format!(
                            "{case:?} cut AFTER round trip {n}: a PARTIAL state {got_delta} (success is {success_delta})"
                        ));
                    }
                }
            }
        }
        eprintln!("QB-CUT {case:?}: round trips of the untouched call {round_trips}");
        assert!(round_trips > 0, "{case:?}: no round trip was counted");
    }
    eprintln!("QB-CUT total cuts {total_cuts}");
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
