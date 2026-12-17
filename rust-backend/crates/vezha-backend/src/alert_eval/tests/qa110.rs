//! Independent QA of VEZHA-110 (the cooldown is per rule and dimension, not per server).
//!
//! What the developer's tests do not reach: stored metadata that cannot be read, every place that
//! can open a MetricAlert incident, many incidents inside the window, rules firing at the same
//! moment, and rows written before the change. A child module of the evaluator tests so that it
//! shares their `world()` and helpers.

use super::*;

// ---------------------------------------------------------------------------
// plain: the key decision on stored metadata that is not what the writer produces
// ---------------------------------------------------------------------------

/// DECISION (pinned): metadata that cannot be read as the writer's JSON object holds NOTHING, so a
/// damaged row never blocks a rule (it cannot be attributed to any rule, and blocking "everything"
/// would bring the per-server silence of VEZHA-110 back). The cost is bounded: the incident that
/// then opens carries valid metadata and holds the cooldown of its own rule. Never a panic.
#[test]
fn metadata_that_is_not_the_writers_json_object_holds_nothing_and_never_panics() {
    let rule = Uuid::new_v4();
    let group = Uuid::new_v4();
    let rule_key = CooldownKey::Rule {
        rule_id: rule,
        dim_hash: "d1",
    };
    let group_key = CooldownKey::Group { group_id: group };
    let unreadable = [
        "",
        " ",
        "{",
        r#"{"rule_id":"#,
        "null",
        "[]",
        "42",
        r#""a string""#,
        "true",
        "{}",
        r#"{"rule_id":5}"#,
        r#"{"rule_id":null}"#,
        r#"{"group_id":5}"#,
        r#"{"group_id":null}"#,
        r#"{"rule_id":["x"],"group_id":{"a":1}}"#,
        "\u{feff}{\"rule_id\":\"x\"}",
        "{\"rule_id\":\"\u{0}\"}",
        "<xml/>",
    ];
    for text in unreadable {
        assert!(
            !incident_holds_cooldown(Some(text), &rule_key),
            "rule key held by {text:?}"
        );
        assert!(
            !incident_holds_cooldown(Some(text), &group_key),
            "group key held by {text:?}"
        );
    }
    let deep = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
    assert!(!incident_holds_cooldown(Some(&deep), &rule_key));
    let long = format!(r#"{{"rule_id":"{}"}}"#, "x".repeat(1_000_000));
    assert!(!incident_holds_cooldown(Some(&long), &rule_key));
}

/// A `dim_hash` that is not a string counts as "no dimension recorded" (the legacy shape), so the
/// incident holds every dimension of its rule; the exact text of the rule id is compared (the
/// writer prints the hyphenated lower-case form); an empty dimension is a dimension of its own.
#[test]
fn a_dimension_that_is_not_text_is_a_missing_one_and_the_rule_id_matches_exactly() {
    let rule = Uuid::new_v4();
    let key = |dim_hash| CooldownKey::Rule {
        rule_id: rule,
        dim_hash,
    };
    let with = |tail: &str| format!(r#"{{"rule_id":"{rule}"{tail}}}"#);
    for (case, stored, dim, holds) in [
        ("number", with(r#","dim_hash":5"#), "d1", true),
        ("null", with(r#","dim_hash":null"#), "d1", true),
        ("array", with(r#","dim_hash":["d1"]"#), "d2", true),
        ("empty text, same", with(r#","dim_hash":"""#), "", true),
        (
            "empty text, default",
            with(r#","dim_hash":"""#),
            "default",
            false,
        ),
        (
            "default, empty",
            with(r#","dim_hash":"default""#),
            "",
            false,
        ),
        ("case differs", with(r#","dim_hash":"D1""#), "d1", false),
    ] {
        assert_eq!(
            incident_holds_cooldown(Some(&stored), &key(dim)),
            holds,
            "{case}"
        );
    }
    let upper = format!(r#"{{"rule_id":"{}"}}"#, rule.to_string().to_uppercase());
    assert!(!incident_holds_cooldown(Some(&upper), &key("d1")));
    let braced = format!(r#"{{"rule_id":"{{{rule}}}"}}"#);
    assert!(!incident_holds_cooldown(Some(&braced), &key("d1")));
    // extra fields never change the decision
    let extra = format!(
        r#"{{"rule_id":"{rule}","metric_key":"m","avg_value":1,"threshold":1,"dim_hash":"d1","x":{{"group_id":"{}"}}}}"#,
        Uuid::new_v4()
    );
    assert!(incident_holds_cooldown(Some(&extra), &key("d1")));
    assert!(!incident_holds_cooldown(
        Some(&extra),
        &CooldownKey::Group {
            group_id: Uuid::new_v4()
        }
    ));
}

/// Every statement that can open an incident, in the production sources (not the tests and not
/// the test fixture): `fire_incident` and `fire_group_incident` only, each behind `in_cooldown`.
/// A third insert path (SSL or licence rules, the NATS handler, an API) must be keyed too, and
/// this fails when one appears so that it is added to the cooldown deliberately.
#[test]
fn only_the_two_fire_functions_insert_incidents_and_both_ask_the_cooldown_first() {
    fn sources(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if path.is_dir() {
                if name != "tests" {
                    sources(&path, out);
                }
                continue;
            }
            if !name.ends_with(".rs") || name.contains("test") || name == "cluster_fixture.rs" {
                continue;
            }
            out.push((
                name,
                std::fs::read_to_string(&path)
                    .unwrap()
                    .replace("\r\n", "\n"),
            ));
        }
    }
    let mut files = Vec::new();
    sources(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(
        files.len() > 5,
        "the source scan found {} files",
        files.len()
    );
    let mut inserting: Vec<(String, usize)> = files
        .iter()
        .map(|(name, text)| (name.clone(), text.matches("INTO incidents").count()))
        .filter(|(_, n)| *n > 0)
        .collect();
    inserting.sort();
    assert_eq!(
        inserting,
        vec![("alert_eval.rs".to_string(), 1)],
        "an incident insert outside `INSERT_INCIDENT_SQL` of alert_eval (VEZHA-208 E-INC: one statement for every kind)"
    );
    let eval = &files.iter().find(|(n, _)| n == "alert_eval.rs").unwrap().1;
    // the statement is used by ONE function, which only `open_or_renotify` calls, after it has read the open incident
    // of the key under the lock; the two fire functions and the offline pass reach the table only through it
    assert_eq!(
        eval.matches("INSERT_INCIDENT_SQL").count(),
        2,
        "the constant and its one use"
    );
    assert_eq!(
        eval.matches("insert_incident(").count(),
        2,
        "the function and its one call"
    );
    let open = eval
        .find("async fn open_or_renotify(")
        .expect("open_or_renotify");
    let body = &eval[open..];
    let body = &body[..body.find("\n}\n").expect("the end of open_or_renotify")];
    let lock = body.find("lock_cooldown(").expect("the lock");
    let decide = body.find("decide(").expect("the decision under the lock");
    assert!(lock < decide, "lock, then the decision");
    // `decide` reads the open incident of the key (`existing`) before anything writes (`insert_incident`)
    let decide_at = eval.find("async fn decide(").expect("decide");
    let decision = &eval[decide_at..];
    let decision = &decision[..decision.find("\n}\n").expect("the end of decide")];
    let check = decision.find("existing(").expect("the check");
    let insert = decision.find("insert_incident(").expect("the insert");
    assert!(check < insert, "check, then insert");
    for caller in [
        "async fn fire_incident(",
        "async fn fire_group_incident(",
        "async fn agent_is_offline(",
    ] {
        let start = eval.find(caller).expect(caller);
        let rest = &eval[start + caller.len()..];
        let end = rest
            .find("\nasync fn ")
            .or_else(|| rest.find("\nfn "))
            .unwrap_or(rest.len());
        assert!(
            rest[..end].contains("open_or_renotify("),
            "{caller} must go through open_or_renotify"
        );
    }
}

// ---------------------------------------------------------------------------
// the database layer
// ---------------------------------------------------------------------------

/// One incident row of the server `web`, started `ago_secs` seconds ago, with the given metadata
/// (`None` = NULL).
///
/// VEZHA-208 E-INC: the row is stored as the migration leaves a row of the previous release, keyed by
/// `legacy_alert_key` (the same reading in SQL: `incident_one_open_schema` compares them); a row whose metadata says
/// nothing has no key, is not constrained and is never found by the evaluator's open-incident lookup.
async fn stored(w: &World, ago_secs: i64, metadata: Option<&str>) {
    let key = vezha_domain::alerting_incident::legacy_alert_key("MetricAlert", metadata);
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global,
                                    started_at, metadata_json, alert_key)
             VALUES (gen_random_uuid(), $1, $2, 't', 'MetricAlert', 'Warning', false,
                     NOW() - make_interval(secs => $3::DOUBLE PRECISION), $4, $5)",
            &[
                &w.id("cluster_id"),
                &w.id("server_id"),
                &(ago_secs as f64),
                &metadata,
                &key,
            ],
        )
        .await
        .unwrap();
}

async fn fire_on(w: &World, db: &PgPool, rule: &EvaluatorRule, dim: &str) {
    fire_incident(
        db,
        &w.met_pool,
        &w.bus,
        rule,
        w.id("server_id"),
        w.id("cluster_id"),
        Severity::Warn,
        90.0,
        dim,
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn rows_with_unreadable_metadata_in_the_window_do_not_block_a_rule_and_do_not_hide_a_holder()
{
    let w = world().await;
    let web = w.id("server_id");
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let junk: [Option<&str>; 8] = [
        None,
        Some(""),
        Some("not json"),
        Some(r#"{"rule_id":"#),
        Some("[]"),
        Some("null"),
        Some("{}"),
        Some(r#"{"rule_id":5}"#),
    ];
    for metadata in junk {
        stored(&w, 10, metadata).await;
    }
    // no panic, nothing blocked: the rule opens its incident next to the damaged rows
    fire(&w, &rule, web, "default").await;
    // (counted by text: `incidents_of` casts every row to JSONB, which the damaged ones refuse)
    assert_eq!(
        w.count(&format!(
            "SELECT count(*) FROM incidents WHERE metadata_json LIKE '%{}%'",
            rule.id
        ))
        .await,
        1
    );
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 9);
    // and that incident holds it
    fire(&w, &rule, web, "default").await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 9);

    // a holder among damaged rows (before and after it) is still found
    w.biz.execute("DELETE FROM incidents", &[]).await.unwrap();
    stored(&w, 10, Some("garbage")).await;
    stored(
        &w,
        10,
        Some(&format!(
            r#"{{"rule_id":"{}","dim_hash":"default"}}"#,
            rule.id
        )),
    )
    .await;
    stored(&w, 10, None).await;
    fire(&w, &rule, web, "default").await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 3);

    // a damaged group row holds no group either
    let group = Uuid::new_v4();
    w.biz.execute("DELETE FROM incidents", &[]).await.unwrap();
    stored(&w, 10, Some(r#"{"group_id":"#)).await;
    let key = CooldownKey::Group { group_id: group };
    assert!(!incident_holds_cooldown(Some(r#"{"group_id":"#), &key));
}

/// Found by QA of VEZHA-110 (a defect of its own), FIXED by the TL of VEZHA-111: the resolve
/// query joined on a bare `metadata_json::JSONB`, so one incident of the server whose metadata is
/// not JSON made the whole query fail and NOTHING of that server was auto-resolved. The cast is
/// now guarded (`pg_input_is_valid`, as in `incident_visibility`): an unreadable row joins
/// nothing and is an orphan (it closes after `ORPHAN_GRACE_SECS`), and the others are resolved
/// as if it was not there (more in `tl111`). Pin flipped deliberately, see TESTING.md.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn one_incident_with_unreadable_metadata_no_longer_stops_the_auto_resolve_of_its_server() {
    let w = world().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    stored(
        &w,
        3600,
        Some(&format!(
            r#"{{"rule_id":"{}","dim_hash":"default"}}"#,
            rule.id
        )),
    )
    .await;
    stored(&w, 3600, Some("not json")).await;
    let telemetry = w.telemetry("server_id", 1, &[]);
    let clear = all_rules_clear(&w).await;
    resolve_stale_incidents(&w.biz_pool, &w.met_pool, &w.bus, &telemetry, &clear).await;
    // before: 0 (the query failed on the unreadable row, so the readable stale incident stayed
    // open too); now both are closed: the readable one by its rule, the unreadable one as an
    // orphan (an hour old, past `ORPHAN_GRACE_SECS`)
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE ended_at IS NOT NULL")
            .await,
        2,
        "the readable stale incident and the unreadable orphan are both closed"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_window_query_scales_with_many_incidents_and_still_finds_a_holder_in_the_middle() {
    let w = world().await;
    let web = w.id("server_id");
    let cluster = w.id("cluster_id");
    let held = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let free = w
        .rule("mem.used_pct", "Above", Some(80), None, 300, None)
        .await;
    // 200 000 incidents long past the window and 50 000 inside it, of other rules, with the one
    // holder of `held` inserted in the middle of the inside ones (heap order = insert order)
    let bulk = |sql: &'static str| {
        let w = &w;
        async move {
            w.biz.execute(sql, &[&cluster, &web]).await.unwrap();
        }
    };
    bulk(
        "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global,
                                started_at, metadata_json)
         SELECT gen_random_uuid(), $1, $2, 't', 'MetricAlert', 'Warning', false,
                NOW() - interval '2 days',
                '{\"rule_id\":\"' || gen_random_uuid() || '\",\"metric_key\":\"m\",\"avg_value\":1.0,\"threshold\":1,\"dim_hash\":\"abcdef0123456789\"}'
         FROM generate_series(1, 200000)",
    )
    .await;
    let inside = "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global,
                                started_at, metadata_json)
         SELECT gen_random_uuid(), $1, $2, 't', 'MetricAlert', 'Warning', false,
                NOW() - interval '30 seconds',
                '{\"rule_id\":\"' || gen_random_uuid() || '\",\"metric_key\":\"m\",\"avg_value\":1.0,\"threshold\":1,\"dim_hash\":\"abcdef0123456789\"}'
         FROM generate_series(1, 25000)";
    bulk(inside).await;
    stored(
        &w,
        30,
        Some(&format!(
            r#"{{"rule_id":"{}","metric_key":"cpu.total","avg_value":1.0,"threshold":1,"dim_hash":"default"}}"#,
            held.id
        )),
    )
    .await;
    bulk(inside).await;
    w.biz.batch_execute("ANALYZE incidents").await.unwrap();
    let total = w.count("SELECT count(*) FROM incidents").await;
    assert_eq!(total, 250_001);

    let started = std::time::Instant::now();
    fire(&w, &held, web, "default").await;
    let held_in = started.elapsed();
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        total,
        "the holder in the middle of 50 000 rows is found"
    );
    let started = std::time::Instant::now();
    fire(&w, &free, web, "default").await;
    let free_in = started.elapsed();
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, total + 1);
    eprintln!(
        "QA110 timing: held {held_in:?}, free {free_in:?} (250 000 incidents, 50 001 in window)"
    );
    // generous: a pass takes well under a second on a quiet host; this only bounds a pathology
    assert!(
        held_in < std::time::Duration::from_secs(20)
            && free_in < std::time::Duration::from_secs(20),
        "held {held_in:?}, free {free_in:?}"
    );

    // what the planner does with the open-incident lookup of VEZHA-208 E-INC (the unique partial index of the key; the
    // old window query this printed is gone)
    let key = rule_alert_key(held.id, "default");
    let mut plan = String::new();
    for row in w
        .biz
        .query(
            "EXPLAIN (ANALYZE, BUFFERS) SELECT id FROM incidents
             WHERE cluster_id = $1 AND server_id = $2 AND alert_key = $3 AND ended_at IS NULL",
            &[&cluster, &web, &key],
        )
        .await
        .unwrap()
    {
        let line: String = row.get(0);
        eprintln!("QA110 EXPLAIN: {line}");
        plan.push_str(&line);
    }
    assert!(
        plan.contains("idx_incidents_one_open_per_alert"),
        "the lookup of the open incident of a key is an index probe among 250 000 rows: {plan}"
    );
    for row in w
        .biz
        .query(
            "SELECT indexname || ' ' || indexdef FROM pg_indexes WHERE tablename = 'incidents'",
            &[],
        )
        .await
        .unwrap()
    {
        eprintln!("QA110 INDEX: {}", row.get::<_, String>(0));
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn rules_firing_at_the_same_moment_on_two_connections_do_not_hide_each_other() {
    let w = world().await;
    let second = PgPool::new(w._db.url(), "qa110-second").await.unwrap();
    let cpu = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let mem = w
        .rule("mem.used_pct", "Above", Some(80), None, 300, None)
        .await;
    let mount_a = compute_dim_hash(&labels(&[("mount", "/")]));
    let mount_b = compute_dim_hash(&labels(&[("mount", "/data")]));

    for round in 0..30 {
        w.biz.execute("DELETE FROM incidents", &[]).await.unwrap();
        // two different rules at once: two incidents, every round
        tokio::join!(
            fire_on(&w, &w.biz_pool, &cpu, "default"),
            fire_on(&w, &second, &mem, "default"),
        );
        assert_eq!(
            w.count("SELECT count(*) FROM incidents").await,
            2,
            "round {round}: two rules"
        );
        w.biz.execute("DELETE FROM incidents", &[]).await.unwrap();
        // two dimensions of one rule at once: two incidents, every round
        tokio::join!(
            fire_on(&w, &w.biz_pool, &cpu, &mount_a),
            fire_on(&w, &second, &cpu, &mount_b),
        );
        assert_eq!(
            w.count("SELECT count(*) FROM incidents").await,
            2,
            "round {round}: two dimensions"
        );
        w.biz.execute("DELETE FROM incidents", &[]).await.unwrap();
        // the SAME rule and dimension at once (two replicas): the advisory lock around the
        // check and the insert makes it exactly one incident every round (before the lock of
        // the VEZHA-110 TL review it was two in 30 of 30 rounds)
        tokio::join!(
            fire_on(&w, &w.biz_pool, &cpu, "default"),
            fire_on(&w, &second, &cpu, "default"),
        );
        assert_eq!(
            w.count("SELECT count(*) FROM incidents").await,
            1,
            "round {round}: the same rule and dimension on two connections"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn rows_written_before_the_change_in_both_shapes_against_every_key() {
    let w = world().await;
    let web = w.id("server_id");
    let cluster = w.id("cluster_id");
    let group = Uuid::new_v4();
    w.biz
        .execute(
            "INSERT INTO alert_rule_groups (id, user_id, cluster_id, name, cooldown_seconds)
             VALUES ($1, $2, $3, 'g', 300)",
            &[&group, &w.id("owner_user_id"), &cluster],
        )
        .await
        .unwrap();
    let member = w
        .rule("cpu.total", "Above", Some(80), None, 300, Some(group))
        .await;
    let alone = w
        .rule("disk.used_pct", "Above", Some(80), None, 300, None)
        .await;
    let other = w
        .rule("mem.used_pct", "Above", Some(80), None, 300, None)
        .await;
    // legacy group incident: no metadata at all; legacy rule incident: no dim_hash
    stored(&w, 20, None).await;
    stored(
        &w,
        20,
        Some(&format!(
            r#"{{"rule_id":"{}","metric_key":"disk.used_pct","avg_value":90.0,"threshold":80}}"#,
            alone.id
        )),
    )
    .await;
    // the legacy group incident holds no rule and no group; the legacy rule incident (no dim_hash) is the `default`
    // dimension of its rule and holds that key only (VEZHA-208 E-INC: the migration keys it so; before it held every
    // dimension of its rule)
    fire(&w, &other, web, "default").await;
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        3,
        "other rule fires"
    );
    for dim in ["default", "a", "b"] {
        fire(&w, &alone, web, dim).await;
    }
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        5,
        "the legacy rule incident holds its `default` dimension only: `a` and `b` opened their own"
    );
    let mut triggers = HashMap::new();
    triggers.insert(member.id, trigger(&member, Severity::Warn, 90.0));
    let all = [member.clone(), alone.clone(), other.clone()];
    let telemetry = w.telemetry("server_id", 1, &[]);
    evaluate_groups(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &all,
        &triggers,
        &telemetry,
    )
    .await;
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        6,
        "the legacy group incident (no group id, no key) does not hold the group: one extra, by design"
    );
    evaluate_groups(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &all,
        &triggers,
        &telemetry,
    )
    .await;
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        6,
        "and the new one does"
    );
}
