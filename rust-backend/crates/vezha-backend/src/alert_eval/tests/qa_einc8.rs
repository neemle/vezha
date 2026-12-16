//! VEZHA-208 E-INC-8, QA attack tests (rulebook 701.4), on top of the developer's `einc8.rs`. Same rules as the QA files before it: no
//! test waits, none reads a duration. Three themes:
//!
//! * the START-UP REFUSAL is the highest risk of the slice (`business_db.incident_reads()` ends the start of `MODE=alert-evaluator` on a
//!   connection string the adapter cannot use): a string that the in-tree pool CAN dial must never be refused here. A corpus of
//!   connection strings (the .NET form the stack uses with every key a deployment adds, the URL forms with every `sslmode`, a pooler
//!   URL, IPv6, a socket path) is run through the in-tree normaliser + driver parse and through the adapter's configuration: every
//!   string the first accepts the second accepts, and the string the adapter dials is parsed by the driver;
//! * FAIL CLOSED: a lookup that cannot be answered (a reads pool on a dead address, no reads at all) leaves the legacy incident
//!   untouched and opens NO second incident, end to end through `open_or_renotify`; the same incident is adopted when the reads work;
//! * the CONNECTION ACCOUNTING of the evaluator process (E-INC-8 adds a pool: 2 + 2 + 2, not 2 + 2).

use super::einc3::{old_incident, old_metadata};
use super::*;
use crate::bootstrap::config::{
    ACCOUNT_POOL_MAX_SIZE, FAVORITES_POOL_MAX_SIZE, INCIDENT_READS_POOL_MAX_SIZE,
    REPOSITORY_POOL_MAX_SIZE, REPOSITORY_STATEMENT_TIMEOUT, incident_reads_pool_config,
    normalize_pg_connection_string,
};
use std::str::FromStr;
use tokio_postgres::config::SslMode;

/// What the in-tree pool can DIAL with `raw`: its own normaliser accepts it, the driver parses the result and the driver is not told to
/// require TLS (the in-tree pool connects with `NoTls`).
fn the_in_tree_pool_can_dial(raw: &str) -> bool {
    let Ok(normalized) = normalize_pg_connection_string(raw) else {
        return false;
    };
    match tokio_postgres::Config::from_str(&normalized) {
        Ok(config) => config.get_ssl_mode() != SslMode::Require,
        Err(_) => false,
    }
}

/// What the evaluator's start asks of the adapter: its configuration of the reads pool from `raw`, the pool built from it, and the
/// string it dials parsed by the driver.
async fn the_adapter_can_dial(raw: &str) -> Result<(), String> {
    let config = incident_reads_pool_config(raw, 10).map_err(|e| format!("config: {e:#}"))?;
    vezha_adapter_postgres::PgIncidentReads::lazy(&config).map_err(|e| format!("pool: {e}"))?;
    let dial = config.dial_string().map_err(|e| format!("dial: {e}"))?;
    tokio_postgres::Config::from_str(&dial)
        .map_err(|e| format!("the driver cannot parse the dial string: {e}"))?;
    Ok(())
}

/// The connection strings of the corpus.
fn corpus() -> Vec<String> {
    let mut all: Vec<String> = Vec::new();
    // the .NET form of the stack (docker-compose.yml, the e2e stack): the five keys, then every key a deployment adds
    let base = "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=s3cret";
    all.push(base.to_string());
    all.push("Host=postgres;Database=vezha;Username=vezha;Password=s3cret".to_string());
    all.push("Host=postgres;Port=5432;Database=vezha;Username=vezha".to_string());
    all.push(format!("{base};"));
    all.push(format!("{base};;"));
    all.push(format!(" {base} "));
    all.push(base.replace(';', " ; "));
    all.push("host=postgres;port=5432;database=vezha;username=vezha;password=x".to_string());
    all.push("HOST=postgres;PORT=5432;DATABASE=vezha;USERNAME=vezha;PASSWORD=x".to_string());
    all.push("Server=postgres;Port=5432;Database=vezha;User Id=vezha;Password=x".to_string());
    all.push("Host=postgres;Port=5432;Database=vezha;User=vezha;Password=x".to_string());
    all.push("Host=postgres;Port=5432;dbname=vezha;user=vezha;Password=x".to_string());
    all.push(
        "Host=db.internal.example;Port=6432;Database=vezha;Username=vezha;Password=x".to_string(),
    );
    all.push("Host=10.0.0.5;Port=5432;Database=vezha;Username=vezha;Password=x".to_string());
    all.push("Host=[::1];Port=5432;Database=vezha;Username=vezha;Password=x".to_string());
    all.push("Host=/var/run/postgresql;Database=vezha;Username=vezha".to_string());
    all.push("Host=a,b;Port=5432;Database=vezha;Username=vezha;Password=x".to_string());
    for extra in [
        "SSL Mode=Disable",
        "SSL Mode=disable",
        "SslMode=Disable",
        "ssl_mode=disable",
        "SSL Mode=Prefer",
        "SSL Mode=Allow",
        "Ssl Mode=Require",
        "SSL Mode=VerifyFull",
        "SSL Mode=VerifyCA",
        "SSL Mode=Bogus",
        "SSL Mode=",
        "Trust Server Certificate=true",
        "Trust Server Certificate=false",
        "SSL Mode=Disable;Trust Server Certificate=true",
        "Encrypt=false",
        "Encrypt=true",
        "Encrypt=optional",
        "Encrypt=strict",
        "SSL=false",
        "SSL=true",
        "Use SSL Stream=false",
        "Pooling=true",
        "Pooling=false",
        "Maximum Pool Size=20",
        "Minimum Pool Size=1",
        "Timeout=15",
        "Command Timeout=30",
        "Connection Idle Lifetime=300",
        "Keepalive=30",
        "Application Name=vezha",
        "Search Path=public",
        "Include Error Detail=true",
        "No Reset On Close=true",
        "Include Realm=true",
        "Channel Binding=Prefer",
        "Channel Binding=Disable",
        "Channel Binding=Require",
        "Gss Encryption Mode=Disable",
        "Gss Encryption Mode=Require",
        "SSL Negotiation=postgres",
        "SSL Negotiation=direct",
        "Root Certificate=/etc/ca.pem",
        "SSL Certificate=/etc/c.pem",
        "Options=-c statement_timeout=5000",
        "Target Session Attributes=read-write",
        "Load Balance Hosts=true",
    ] {
        all.push(format!("{base};{extra}"));
    }
    // passwords with the characters that break a naive splitter
    for password in [
        "p'q",
        "p\\q",
        "p=q",
        "p q",
        "p\"q",
        "pä-日本",
        "a;b",
        "a=b=c",
        "'quoted'",
        "",
    ] {
        all.push(format!(
            "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password={password}"
        ));
    }
    // URL forms
    let url = "postgres://vezha:s3cret@postgres:5432/vezha";
    all.push(url.to_string());
    all.push("postgresql://vezha:s3cret@postgres/vezha".to_string());
    all.push("postgres://vezha@postgres/vezha".to_string());
    all.push("postgres://postgres/vezha".to_string());
    all.push("postgres:///vezha".to_string());
    all.push("postgres://vezha:s%40cret@postgres/vezha".to_string());
    all.push("postgres://vezha:s3cret@[::1]:5432/vezha".to_string());
    all.push("postgres://vezha:s3cret@a:5432,b:5432/vezha".to_string());
    all.push("postgres://vezha:s3cret@%2Fvar%2Frun%2Fpostgresql/vezha".to_string());
    all.push(
        "postgres://vezha:s3cret@pgbouncer:6432/vezha?application_name=vezha&sslmode=disable"
            .to_string(),
    );
    all.push("postgres://vezha:s3cret@pgbouncer:6432/vezha?pgbouncer=true".to_string());
    all.push("postgres://vezha:s3cret@postgres/vezha?".to_string());
    all.push("postgres://vezha:s3cret@postgres/vezha?&".to_string());
    all.push("postgres://vezha:s3cret@postgres/vezha?sslmode=disable&".to_string());
    all.push(
        "postgres://vezha:s3cret@postgres/vezha?application_name=x&&sslmode=disable".to_string(),
    );
    all.push("postgres://vezha:s3cret@postgres:5432/vezha?".to_string());
    all.push("postgresql://vezha:s3cret@postgres/vezha?".to_string());
    all.push("postgres://vezha:s3cret@postgres/vezha#fragment".to_string());
    all.push("postgres://vezha:s3cret@postgres/vezha?application_name=a%20b".to_string());
    all.push("postgres://vezha:s3cret@postgres/vezha?connect_timeout=5".to_string());
    all.push("postgres://vezha:s3cret@postgres/vezha?target_session_attrs=read-write".to_string());
    all.push("postgres://vezha:s3cret@postgres/vezha?keepalives=0".to_string());
    all.push("postgres://vezha:s3cret@postgres/vezha?keepalives_idle=30".to_string());
    all.push(
        "postgres://vezha:s3cret@postgres/vezha?options=-c%20search_path%3Dpublic".to_string(),
    );
    all.push(
        "postgres://vezha:s3cret@postgres/vezha?options=-csearch_path%3Dpublic&sslmode=disable"
            .to_string(),
    );
    all.push(
        "postgres://vezha:s3cret@postgres/vezha?OPTIONS=-c%20search_path%3Dpublic".to_string(),
    );
    for mode in [
        "disable",
        "DISABLE",
        "allow",
        "prefer",
        "Prefer",
        "require",
        "REQUIRE",
        "verify-ca",
        "verify-full",
        "bogus",
        "",
    ] {
        all.push(format!("{url}?sslmode={mode}"));
        all.push(format!("{url}?application_name=x&sslmode={mode}"));
        all.push(format!("{url}?SslMode={mode}"));
    }
    for extra in [
        "sslnegotiation=postgres",
        "sslnegotiation=direct",
        "sslcert=/c.pem",
        "sslkey=/k.pem",
        "sslrootcert=/r.pem",
        "sslpassword=x",
        "sslcompression=0",
        "channel_binding=require",
        "channel_binding=prefer",
        "channel_binding=disable",
        "gssencmode=disable",
        "gssencmode=require",
        "krbsrvname=postgres",
        "tcp_user_timeout=30000",
        "keepalives_interval=10",
        "keepalives_retries=3",
        "load_balance_hosts=random",
        "target_session_attrs=any",
    ] {
        all.push(format!("{url}?{extra}"));
        all.push(format!("{url}?sslmode=disable&{extra}"));
    }
    all
}

#[tokio::test]
async fn qa8_no_connection_string_the_in_tree_pool_can_dial_is_refused_by_the_evaluators_start() {
    let corpus = corpus();
    assert!(
        corpus.len() >= 150,
        "the corpus has {} strings",
        corpus.len()
    );
    let (mut usable, mut refused_both, mut false_refusals) = (0usize, 0usize, Vec::new());
    let mut adapter_only = Vec::new();
    for raw in &corpus {
        let in_tree = the_in_tree_pool_can_dial(raw);
        let adapter = the_adapter_can_dial(raw).await;
        match (in_tree, &adapter) {
            (true, Ok(())) => usable += 1,
            (true, Err(why)) => false_refusals.push(format!("{raw:?}: {why}")),
            (false, Ok(())) => adapter_only.push(raw.clone()),
            (false, Err(_)) => refused_both += 1,
        }
    }
    println!(
        "qaei8 corpus: {} strings, {usable} dialled by both, {refused_both} refused by both, {} accepted only by the adapter, {} FALSE REFUSALS",
        corpus.len(),
        adapter_only.len(),
        false_refusals.len()
    );
    // qa8 PIN (finding F-QA8-2), FLIPPED (VEZHA-29 S-RAW-1b, 701.1): a URL that ends in a bare `?` or `&` (a template `?${DB_PARAMS}` with
    // nothing in it) was dialled by the in-tree pool, and the adapter's dial string for it (`..?&options=..`) was a string the driver
    // cannot parse: four strings were false refusals. On the merged tree (batch 14: PG2c-6 / PG2c-7 / PG2c-8 rebuilt how the in-tree pool
    // reads a string) the in-tree pool refuses those four too, so they are "refused by both" and the list the pin named is EMPTY, which is
    // the plain "no false refusal" this comment promised for that day. Not caused by the migrator: the corpus asks the pools, not the schema
    // step, and the two normalisers of the schema step agree on 26 shapes (`startup_sraw1_qa_tests`).
    let known: Vec<String> = Vec::new();
    assert_eq!(
        false_refusals, known,
        "a string the in-tree pool dials is refused (or cannot be dialled) by the evaluator's reads pool: an outage at start-up or a blind evaluator"
    );
    assert!(
        usable >= 80,
        "the corpus must hold many usable strings, not only refused ones ({usable})"
    );
    // the stack's own shape, named
    assert!(
        the_adapter_can_dial("Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=x")
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn qa8_the_reads_pool_has_the_repositories_bounds_and_a_string_with_options_loses_the_statement_bound()
 {
    let plain = incident_reads_pool_config(
        "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=x",
        10,
    )
    .expect("a usable string");
    assert_eq!(plain.max_size, INCIDENT_READS_POOL_MAX_SIZE);
    assert_eq!(plain.statement_timeout, Some(REPOSITORY_STATEMENT_TIMEOUT));
    assert_eq!(
        plain.lock_timeout, None,
        "a read: the statement bound is its one server-side bound"
    );
    let dial = plain.dial_string().expect("dial");
    assert!(
        dial.contains("statement_timeout"),
        "the bound is in the startup packet: {dial}"
    );
    // a string that sets `options` itself: the pool is built from the string AS IT IS and has no statement bound at all (a
    // warning names the pool). Pinned: a lookup behind an ACCESS EXCLUSIVE lock then waits for as long as the lock is held,
    // while the evaluator holds its transaction's connection and the advisory lock of the key
    let own =
        incident_reads_pool_config("postgres://u:p@h/d?options=-c%20search_path%3Dpublic", 10)
            .expect("usable");
    assert_eq!(
        own.statement_timeout, None,
        "qa8 pin: options in the string = no statement bound on the reads pool"
    );
    assert!(
        !own.dial_string()
            .expect("dial")
            .contains("statement_timeout")
    );
}

#[test]
fn qa8_the_connection_accounting_of_the_evaluator_process_is_six_and_one_container_per_mode_is_the_sum_of_its_pools()
 {
    use crate::ServiceMode::{
        AlertEvaluator, AuditExport, BusinessApi, DbMigrator, Enrollment, Ingress, LiveView,
        Notifications,
    };
    use crate::pg_pool::PoolConfig;
    let business = PoolConfig::default_max_size(AlertEvaluator);
    let metrics = business.min(4);
    let reads = business.min(INCIDENT_READS_POOL_MAX_SIZE);
    // the evaluator's two in-tree pools and the new pool of the incident reads
    assert_eq!((business, metrics, reads), (2, 2, 2));
    assert_eq!(
        business + metrics + reads,
        6,
        "the evaluator process before E-INC-8 held 4"
    );
    // the accounting of `qa_a_replica_holds_at_most_its_three_pools_connections_under_a_crowd_of_every_kind` says 41 for one container
    // of every mode; the pool of the reads makes it 43 (E-INC-8 left that test's number, which counts the in-tree defaults only)
    let defaults: usize = [
        BusinessApi,
        Ingress,
        Enrollment,
        Notifications,
        AlertEvaluator,
        LiveView,
        AuditExport,
        DbMigrator,
    ]
    .into_iter()
    .map(PoolConfig::default_max_size)
    .sum();
    let business_api = PoolConfig::default_max_size(BusinessApi);
    // (S-RAW-1b: since PG2c-4 the directory pool is `REPOSITORY_POOL_MAX_SIZE` = 6 and the account standing's two connections are their own
    // pool, `ACCOUNT_POOL_MAX_SIZE`: 6 + 2 are the 8 this line counted as one constant at E-INC-8. The accounting is the same 41; the test
    // omitted the constant that was carved out of the eight, which is what made it read 39 on the merged tree.)
    let repositories = business_api.min(REPOSITORY_POOL_MAX_SIZE)
        + business_api.min(ACCOUNT_POOL_MAX_SIZE)
        + business_api.min(FAVORITES_POOL_MAX_SIZE);
    // (VEZHA-29 S-RAW-11b, 701.1: derived from `PINNED_ACCOUNT_POOL` (6); typed 43 and 45 by S-RAW-11 for an account class of 4, 41 and 43
    // before it)
    let account_class = crate::sraw13b_tests::PINNED_ACCOUNT_POOL;
    assert_eq!(defaults + repositories, 31 + 6 + account_class + 2);
    assert_eq!(
        defaults + repositories + reads,
        31 + 6 + account_class + 2 + 2,
        "one container per mode peaks at the in-tree pools of the eight modes (31) + the directory, account and favourites classes + the incident reads (2)"
    );
}

/// The condition of a rule on the fixture's server, as the evaluator's firing builds it.
fn condition<'a>(w: &World, key: &'a str, lock: &'a str) -> Condition<'a> {
    Condition {
        cluster_id: w.id("cluster_id"),
        server_id: w.id("server_id"),
        key,
        kind: METRIC_ALERT_TYPE,
        is_global: false,
        lock_name: lock,
        title: "qa8",
        severity: Severity::Warn,
        metadata: "{}",
        threshold: None,
        opened: ("AlertTriggered", "opened"),
        detail: "d",
        cooldown_secs: 300,
    }
}

async fn tally(w: &World) -> (i64, i64, i64) {
    (
        w.count("SELECT count(*) FROM incidents").await,
        w.count("SELECT count(*) FROM incidents WHERE alert_key IS NOT NULL")
            .await,
        w.count("SELECT count(*) FROM incident_events").await,
    )
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa8_a_lookup_that_cannot_be_answered_opens_no_second_incident_end_to_end_and_the_same_incident_is_adopted_when_it_can()
 {
    let w = world().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    old_incident(
        &w,
        "Warning",
        3_600,
        Some(&old_metadata(&rule, Some("default"))),
    )
    .await;
    let key = vezha_domain::alerting_incident::rule_alert_key(rule.id, "default");
    let lock = "vezha:test:qa8";
    let c = condition(&w, &key, lock);
    assert_eq!(tally(&w).await, (1, 0, 0), "one legacy incident, keyless");
    // (a) the reads pool is on a dead address (the in-tree connection of the pool is the live one)
    let dead = w
        .biz_pool
        .with_connection_string("postgres://postgres@127.0.0.1:1/none".to_string());
    for _ in 0..3 {
        let answer = open_or_renotify(&dead, &c).await;
        assert!(
            matches!(answer, Opened::Held),
            "a lookup that cannot be had holds the incident quiet"
        );
    }
    assert_eq!(
        tally(&w).await,
        (1, 0, 0),
        "no duplicate, no adoption, no event: nothing was written"
    );
    // (b) no reads at all (a string the adapter cannot use: the start refuses it, this is the pool that is built anyway)
    let none = w.biz_pool.with_connection_string(String::new());
    assert!(none.incident_reads().is_none());
    for _ in 0..3 {
        assert!(matches!(open_or_renotify(&none, &c).await, Opened::Held));
    }
    assert_eq!(tally(&w).await, (1, 0, 0));
    // (c) the reads work: the SAME incident is adopted (keyed, one incident in all, not announced)
    let answer = open_or_renotify(&w.biz_pool, &c).await;
    assert!(
        !matches!(answer, Opened::New(_)),
        "an adoption is never announced as a new incident"
    );
    let (incidents, keyed, _) = tally(&w).await;
    assert_eq!(
        (incidents, keyed),
        (1, 1),
        "the legacy incident is keyed, no second one was opened"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa8_a_lookup_that_fails_for_a_condition_with_no_incident_opens_nothing_either() {
    // the worst case of fail-open: the reads pool is dead and there is NO incident at all. `Existing::Missing` would open one; the
    // failed lookup must answer Quiet (an `Err`), because the incident may exist (a legacy one) and a duplicate is never repaired
    let w = world().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let key = vezha_domain::alerting_incident::rule_alert_key(rule.id, "default");
    let lock = "vezha:test:qa8b";
    let c = condition(&w, &key, lock);
    let dead = w
        .biz_pool
        .with_connection_string("postgres://postgres@127.0.0.1:1/none".to_string());
    assert!(matches!(open_or_renotify(&dead, &c).await, Opened::Held));
    assert_eq!(
        tally(&w).await,
        (0, 0, 0),
        "nothing opened while the lookup cannot be answered"
    );
    // and with the reads back, the first breach opens it
    assert!(matches!(
        open_or_renotify(&w.biz_pool, &c).await,
        Opened::New(_)
    ));
    assert_eq!(tally(&w).await.0, 1);
}
