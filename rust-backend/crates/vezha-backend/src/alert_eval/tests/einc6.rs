//! VEZHA-208 E-INC-6: the findings of the E-INC-5 QA review. F-QA5-1 the open duplicates of an AND-group that lists a
//! rule no longer hide the rule's own `default` incident (a rule key leaves the rows with a quoted uuid `group_id` out
//! of its candidate set), F-QA5-2 the collapse of the owner-run script and of the start-up block reads the ranked set
//! once (no LATERAL over it per group), N-1 the process reads the start-up indexes ONCE (the schema step's read gives
//! the report and the evaluator's adoption flag), N-2 the owner-run script ends with a check that fails on an INVALID
//! index. A child module of the evaluator tests.
//!
//! No test measures a duration. The bound of the start-up read is exercised on the PAUSED clock of the runtime, never
//! against a wall-clock threshold; no test asserts on a process-global counter.

use super::*;
use crate::pg_test_harness::TestDb;
use crate::startup::{StartupLimits, apply_business_schema};
use crate::{START_UP_READ_LIMIT, adoption_of, bounded_read, check_start_up_indexes};
use serde_json::json;

/// The group of the piles: its uuid holds hex LETTERS, so that the upper-case spelling differs from the lower-case one.
const GROUP: &str = "7777777a-7777-4777-8777-00000000000b";

/// The owner-run script of the one-open migration (read from the adapter crate that owns it).
const OWNER_SCRIPT: &str = include_str!(concat!(
    "../../../../vezha-adapter-postgres/migrations/business/",
    "00000000000008_incident_one_open/runbook-up-concurrently.sql"
));

/// The text of the production part of the evaluator (everything before its tests).
fn production() -> String {
    let source = include_str!("../../alert_eval.rs").replace("\r\n", "\n");
    source[..source.find("#[cfg(test)]").unwrap_or(source.len())].to_owned()
}

/// The failed checks of one scan, kept and reported TOGETHER (a planted mutation is seen by its own check).
#[derive(Default)]
struct Checks(Vec<String>);

impl Checks {
    fn that(&mut self, holds: bool, what: &str) {
        if !holds {
            self.0.push(what.to_string());
        }
    }

    fn all_hold(self) {
        assert!(
            self.0.is_empty(),
            "{} check(s) failed:\n  {}",
            self.0.len(),
            self.0.join("\n  ")
        );
    }
}

/// The text of a statement without its whitespace runs (the formatter may break a line anywhere).
fn squeezed(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The code of a script of the one-open migration as its statements run when no open key is held twice (E-INC-7,
/// F-QA6-2; the same reading as `common::psql_script_code` of the adapter's tests): the `--` comment lines gone, every
/// `\if :the_keys_collide` block (the retry passes) skipped and the `\else` of the last one taken, a line `\gset`
/// turned into the `;` that ends the statement before it. Any other backslash line is refused.
pub(super) fn psql_code(script: &str) -> String {
    let mut code = String::new();
    // one entry per open `\if`: (is this branch taken, is the enclosing code taken, what the condition read)
    let mut open: Vec<(bool, bool, bool)> = Vec::new();
    for line in script.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("--") {
            continue;
        }
        let active = open.last().is_none_or(|&(taken, _, _)| taken);
        if let Some(condition) = trimmed.strip_prefix("\\if ") {
            // E-INC-8: `true` (the gate of the first lines) and `:the_columns_are_missing` (the guard of the three
            // `ALTER TABLE`s) are TAKEN, the retry passes (`:the_keys_collide`) are not
            let read = match condition.trim() {
                "true" | ":the_columns_are_missing" => true,
                ":the_keys_collide" => false,
                other => panic!("an `\\if` not known: {other}"),
            };
            open.push((active && read, active, read));
        } else if trimmed == "\\else" {
            let (_, enclosing, read) = open.pop().expect("an `\\else` with no `\\if`");
            open.push((enclosing && !read, enclosing, read));
        } else if trimmed == "\\endif" {
            open.pop().expect("an `\\endif` with no `\\if`");
        } else if !active || trimmed.starts_with("\\echo ") || trimmed == "\\set ON_ERROR_STOP on" {
            continue;
        } else if trimmed == "\\gset" {
            code.push_str(";\n");
        } else if trimmed.starts_with('\\') {
            panic!("a meta-command not known: {trimmed}");
        } else {
            code.push_str(line);
            code.push('\n');
        }
    }
    assert!(open.is_empty(), "an `\\if` that is never closed");
    code
}

/// The statements of the owner-run script when no open key is held twice: the comment lines gone, the retry passes
/// skipped, split at `;` (no `;` inside a literal).
fn script_statements() -> Vec<String> {
    psql_code(OWNER_SCRIPT)
        .split(';')
        .map(squeezed)
        .filter(|s| !s.is_empty())
        .collect()
}

// ---------------------------------------------------------------------------
// Plain tier
// ---------------------------------------------------------------------------

#[test]
fn a_rule_keys_candidates_leave_out_the_rows_with_a_group_id_and_the_group_key_is_untouched() {
    // F-QA5-1: the exclusion is in the EXISTING statement (no new literal), in the candidate set (before the cut), for
    // a rule key only, and as wide as the judge below it is narrow
    // E-INC-8 (701.1): the statements are the adapter's typed ones; the facts are read from the text the query
    // builder generates (the statement, and its bound values: the exclusion's pattern is a bound text, the operators
    // are declared)
    let (c, s) = (Uuid::nil(), Uuid::nil());
    let candidates = vezha_adapter_postgres::legacy_candidates_statement(c, s, "rule:x:d1", 500);
    let judge = vezha_adapter_postgres::legacy_judge_statement(vec![c], "rule:x:d1");
    let uuid = "[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}";
    // E-INC-7 (F-QA6-1): case-SENSITIVE over the key name (`!~`: a jsonb key is, and the judge reads `group_id` only),
    // the hex digits in both cases (the judge's `~*` takes either)
    let both_cases = uuid.replace("a-f", "a-fA-F");
    let pattern = format!(r#""group_id"\s*:\s*"{both_cases}""#);
    let mut checks = Checks::default();
    checks.that(
        candidates.contains(&format!("{pattern:?}"))
            && candidates.contains(r#"OR "incidents"."metadata_json" !~ $39)"#)
            && !candidates.contains("!~*"),
        "the candidate set holds the exclusion of the quoted uuid group id, case-sensitive over the key name",
    );
    checks.that(
        candidates.contains(
            r#"(split_part($35, $36, $37) != $38) OR "incidents"."metadata_json" !~ $39"#,
        ),
        "the exclusion is for a rule key only",
    );
    checks.that(
        candidates.find("!~ $39") < candidates.find("ORDER BY"),
        "the exclusion is applied BEFORE the cut",
    );
    checks.that(
        candidates.find("!~ $39") > candidates.find("ILIKE (((($30"),
        "the exclusion follows the dimension filter (one more predicate of the same WHERE)",
    );
    checks.that(
        judge.contains(&format!("{:?}", format!("^{uuid}$"))) && judge.contains(" !~* "),
        "the judge refuses a rule key's row whose group id is a uuid: the exclusion takes out nothing it \
         would accept",
    );
    let group_judged = concat!(
        "lower((CASE WHEN (pg_input_is_valid(\"incidents\".\"metadata_json\", $6)) THEN ",
        "(CAST(\"incidents\".\"metadata_json\" AS jsonb)) END ->> $7)) = split_part($8, $9, $10)"
    );
    checks.that(
        judge.contains(group_judged),
        "a group key is judged by its group id (the exclusion leaves group keys alone)",
    );
    checks.that(
        format!("{candidates}{judge}").matches("group_id").count() == 3,
        "the group id is named three times: the exclusion and the judge's two readings, no more",
    );
    checks.all_hold();
}

#[test]
fn the_exclusion_adds_no_statement_and_no_call_site() {
    // the architecture gate counts SQL literals and calls: this slice adds none
    let source = production();
    let mut checks = Checks::default();
    // E-INC-8 (701.1): the legacy statement is the adapter's typed query; the evaluator defines ONE statement of the
    // lookup
    checks.that(
        !source.contains("LEGACY_INCIDENT_SQL")
            && source.matches("const KEYED_INCIDENT_SQL: &str").count() == 1,
        "the evaluator defines the keyed statement once and holds no text of the legacy one",
    );
    let find = source
        .split("async fn find_open(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("find_open");
    checks.that(
        find.matches("query_opt(").count() == 1,
        "ONE call site for the keyed statement",
    );
    checks.that(
        include_str!("../../alert_eval.rs").lines().count() <= 2_000,
        "alert_eval.rs stays within the 2 000 lines of the architecture gate",
    );
    checks.all_hold();
}

#[test]
fn the_collapse_reads_the_ranked_set_once_in_both_forms() {
    // F-QA5-2: the three LATERALs that scanned the whole ranked set per duplicate group are gone; the newest Critical
    // and the latest acknowledgement are picked by one `DISTINCT ON` pass each, the survivor's metadata by a join
    let block = include_str!(
        "../../../../vezha-adapter-postgres/migrations/business/00000000000001_baseline/up.sql"
    );
    let mut checks = Checks::default();
    for (name, text) in [
        ("the owner-run script", OWNER_SCRIPT),
        ("the start-up block", block),
    ] {
        let text = squeezed(text);
        let start = text.find("WITH parsed AS (").expect("the collapse");
        // the FIRST collapse: up to the keying that follows it (the owner-run script repeats both, E-INC-7)
        let end = text[start..]
            .find("UPDATE incidents i SET alert_key = CASE")
            .expect("the keying")
            + start;
        let collapse = &text[start..end];
        let (_, update) = collapse
            .split_once("UPDATE incidents s SET")
            .expect("the final UPDATE");
        checks.that(
            !update.contains("LATERAL")
                && !update.contains("WHERE r.survivor")
                && !update.contains("WHERE r.id = d.survivor"),
            &format!(
                "{name}: the final UPDATE has no LATERAL and no scan of the ranked set per group"
            ),
        );
        let newest = "SELECT DISTINCT ON (survivor) survivor, title, metadata_json FROM ranked \
                      WHERE severity = 'Critical' ORDER BY survivor, t DESC, id";
        let acks = "SELECT DISTINCT ON (survivor, severity = 'Critical') survivor, severity = 'Critical' AS crit, \
                    acknowledged_at, acknowledged_by FROM ranked WHERE acknowledged_at IS NOT NULL \
                    ORDER BY survivor, severity = 'Critical', acknowledged_at DESC, id";
        checks.that(
            collapse.contains(newest) && collapse.contains(acks),
            &format!("{name}: the newest Critical and the latest acknowledgement of each class, one pass each"),
        );
        checks.that(
            update.contains("LEFT JOIN newest c ON c.survivor = d.survivor")
                && update.contains("FROM ranked r WHERE r.rn = 1) o ON o.id = d.survivor")
                && update
                    .contains("LEFT JOIN acks a ON a.survivor = d.survivor AND a.crit = d.crit"),
            &format!("{name}: the three are joined by the survivor"),
        );
    }
    checks.all_hold();
}

#[test]
fn the_owner_run_script_ends_with_a_check_that_the_index_is_valid_and_it_is_one_statement_with_no_semicolon()
 {
    // N-2: after an interrupted `CREATE INDEX CONCURRENTLY` the build statement (`IF NOT EXISTS`) takes the INVALID
    // index for present; the last statement fails then, with a message that says what the owner does
    let statements = script_statements();
    let last = statements.last().expect("the script has statements");
    let build = &statements[statements.len() - 2];
    let mut checks = Checks::default();
    checks.that(
        statements.len() == 10
            && build.starts_with("CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS"),
        "the build is the ninth statement and the check follows it (E-INC-7: the check of the keys is the seventh; \
         E-INC-8: the check of the columns is the first)",
    );
    checks.that(
        last.starts_with("SELECT CASE WHEN EXISTS (SELECT 1 FROM pg_index x JOIN pg_class c ON c.oid = x.indexrelid")
            && last.contains("c.relname = 'idx_incidents_one_open_per_alert'")
            && last.contains("x.indrelid = 'incidents'::regclass")
            && last.contains("AND x.indisvalid) THEN 1 WHEN EXISTS"),
        "the check asks the catalogue for a VALID index on the table `incidents`, resolved as the script does",
    );
    checks.that(
        !last.contains("current_schema") && !last.contains("relnamespace"),
        "the check does not look in the current schema (F-QA6-5: the search path decides where the table is)",
    );
    checks.that(
        last.contains("THEN (SELECT '")
            && last.contains("ELSE (SELECT '")
            && last.contains("')::int END")
            && last.contains("does not exist on the table incidents"),
        "an invalid or a missing index fails the statement, each with its own message (a cast error that carries it; \
         a subquery, so that the planner does not fold it into a failure of the valid case)",
    );
    for word in [
        "INVALID",
        "the owner must drop it",
        "run this script again",
        "CREATE INDEX CONCURRENTLY",
    ] {
        checks.that(last.contains(word), &format!("the message names `{word}`"));
    }
    checks.that(
        !last.contains("DROP") && !last.contains("BEGIN"),
        "no DROP or BEGIN in the code of the script (it runs outside a transaction and deletes nothing)",
    );
    let header = squeezed(
        &OWNER_SCRIPT
            .lines()
            .filter(|line| line.trim_start().starts_with("--"))
            .map(|line| line.trim_start().trim_start_matches('-'))
            .collect::<Vec<_>>()
            .join(" "),
    );
    checks.that(
        header.contains("DROP INDEX CONCURRENTLY idx_incidents_one_open_per_alert")
            && header.contains("the last statement of this script FAILS"),
        "the header says how the owner drops the index and that the last statement of the script fails on it",
    );
    checks.all_hold();
}

#[test]
fn the_process_reads_the_start_up_indexes_once_and_the_evaluator_takes_its_flag_from_that_read() {
    // N-1: ONE bounded read (the schema step's), reported and handed back; the evaluator's arm makes no read of its own
    let utility = &include_str!("../../bootstrap/utility.rs").replace("\r\n", "\n");
    let startup = &include_str!("../../startup.rs").replace("\r\n", "\n");
    let modes = &include_str!("../../bootstrap/modes.rs").replace("\r\n", "\n");
    let arm = modes
        .split("ServiceMode::AlertEvaluator => {")
        .nth(1)
        .and_then(|rest| rest.split("ServiceMode::Notifications => {").next())
        .expect("the AlertEvaluator arm of spawn_aux_workers");
    let schema_step = startup
        .split("pub(crate) async fn apply_business_schema(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("apply_business_schema");
    let mut checks = Checks::default();
    checks.that(
        utility.matches("read_start_up_indexes(").count() == 3
            && utility.matches("query_one(START_UP_INDEXES_SQL").count() == 1,
        "the statement has ONE call, inside `read_start_up_indexes`, which is defined once and called twice (the \
         business API's report and the schema step's check): no third reader in the file",
    );
    let calls = |text: &str| text.matches("read_start_up_indexes(").count();
    checks.that(
        calls(startup) == 0 && calls(modes) == 0 && calls(&production()) == 0,
        "no other production file reads the indexes itself",
    );
    checks.that(
        squeezed(schema_step).contains("Ok(check_start_up_indexes(&client).await)")
            && !schema_step.contains("report_missing_trial_index"),
        "the schema step makes the check once and hands the read back",
    );
    checks.that(
        arm.contains("adoption_of(start_up_read)")
            && !arm.contains("legacy_adoption_at_start")
            && !arm.contains("read_start_up_indexes")
            && !arm.contains("check_start_up_indexes")
            && !arm.contains("business_db.get()"),
        "the evaluator's arm decides from the read it was given and reads nothing",
    );
    checks.that(
        modes.contains("let (aux_state, start_up_read) = build_aux_mode_state(mode).await?;")
            && modes.contains("spawn_aux_workers(mode, start_up_read).await?;")
            && modes.contains(
                "start_up_read = startup::apply_business_schema_at_start(&business_conn).await?;",
            ),
        "the read travels from the schema step to the workers",
    );
    checks.that(
        !utility.contains("fn legacy_adoption_at_start"),
        "the second reader is gone",
    );
    checks.that(
        utility.contains(
            "pub(crate) const START_UP_READ_LIMIT: StdDuration = StdDuration::from_secs(10);",
        ),
        "the bound of the one read is the named limit",
    );
    checks.all_hold();
}

#[tokio::test(start_paused = true)]
async fn the_one_read_that_never_answers_gives_the_report_and_the_flag_after_one_limit_not_two() {
    // N-1 on the PAUSED clock: the report and the adoption flag are made from ONE read, so the start-up waits one
    // limit for them (two reads, each bounded, waited twice that: 20.36 s measured in a real process)
    let started = tokio::time::Instant::now();
    let never = std::future::pending::<Result<(bool, bool, i64), String>>();
    // (the guard is twice the limit: a read with no bound would wait for ever and the guard would fire first)
    let read = tokio::time::timeout(
        START_UP_READ_LIMIT * 2,
        bounded_read(START_UP_READ_LIMIT, never),
    )
    .await
    .expect("the read ended at its limit, before the guard");
    let reported = crate::report_start_up_read(read);
    let adoption = adoption_of(read);
    assert_eq!(read, None, "unreadable at the limit");
    assert!(
        !reported,
        "an unreadable check reports nothing and says the trial index is not absent"
    );
    assert_eq!(adoption, LegacyAdoption::Possible);
    assert!(
        started.elapsed() >= START_UP_READ_LIMIT,
        "not before the limit"
    );
    assert!(
        started.elapsed() < START_UP_READ_LIMIT * 2,
        "one limit, not two: {:?}",
        started.elapsed()
    );
    // a read that answers serves both users as it is
    let answered = bounded_read(START_UP_READ_LIMIT, async {
        Ok::<_, String>((false, true, 2_001))
    })
    .await;
    assert!(
        crate::report_start_up_read(answered),
        "the trial index is absent"
    );
    assert_eq!(adoption_of(answered), LegacyAdoption::Possible);
}

#[test]
fn no_line_this_slice_added_to_its_test_files_is_over_120_characters() {
    let mut checks = Checks::default();
    for (name, text) in [("einc6.rs", include_str!("einc6.rs"))] {
        for (number, line) in text.lines().enumerate() {
            let width = line.chars().count();
            checks.that(
                width <= 120,
                &format!("{name}:{}: {width} characters", number + 1),
            );
        }
    }
    checks.all_hold();
}

// ---------------------------------------------------------------------------
// Database tier: F-QA5-1
// ---------------------------------------------------------------------------

/// One open keyless `MetricAlert` of the fixture's server with `metadata` verbatim, started `age` seconds ago.
async fn row(w: &World, metadata: &str, age: i32) -> Uuid {
    w.biz
        .query_one(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at,
                                    metadata_json)
             VALUES (gen_random_uuid(), $1, $2, 'row', 'MetricAlert', 'Warning', false,
                     NOW() - make_interval(secs => $3), $4) RETURNING id",
            &[
                &w.id("cluster_id"),
                &w.id("server_id"),
                &f64::from(age),
                &metadata,
            ],
        )
        .await
        .unwrap()
        .get(0)
}

/// `n` older rows of the group `group` that list `rule` in `rule_ids`, `text` their metadata over `g` (1..=n).
async fn group_pile(w: &World, n: i32, metadata: &str) {
    let sql = format!(
        "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, metadata_json)
         SELECT gen_random_uuid(), $1, $2, 'group pile', 'MetricAlert', 'Warning', false,
                NOW() - make_interval(secs => 10000.0 + g), {metadata}
         FROM generate_series(1, $3::INT) g"
    );
    w.biz
        .execute(&sql, &[&w.id("cluster_id"), &w.id("server_id"), &n])
        .await
        .unwrap();
}

async fn lookup(w: &World, key: &str, cap: i64) -> Option<Uuid> {
    w.find(key, LegacyAdoption::Possible, cap)
        .await
        .unwrap_or_else(|()| panic!("the statement failed for the key {key:?}"))
        .map(|open| open.id)
}

/// The rule id of probe `n` (one rule per probe, so that one pile never hides another probe's rows).
fn rule_of(n: u32) -> String {
    format!("66666666-6666-4666-8666-{n:012}")
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_pile_of_group_rows_that_list_a_rule_does_not_hide_its_default_incident_at_500_50_and_7()
{
    // F-QA5-1, the QA's lab shape: 520 older open duplicates of ONE group that lists the rule, then the rule's own
    // incident (no dimension: `default`) and a hash one. Before E-INC-6 the first was found only at 701.
    let w = world().await;
    let rule = rule_of(1);
    group_pile(
        &w,
        520,
        &format!(r#"jsonb_build_object('group_id', '{GROUP}', 'rule_ids', jsonb_build_array('{rule}'))::text"#),
    )
    .await;
    let own_default = row(
        &w,
        &json!({"rule_id": rule, "threshold": 80}).to_string(),
        300,
    )
    .await;
    let own_hash = row(
        &w,
        &json!({"rule_id": rule, "dim_hash": "feedfacecafebeef", "threshold": 80}).to_string(),
        300,
    )
    .await;
    for cap in [700_i64, 500, 50, 7] {
        assert_eq!(
            lookup(&w, &format!("rule:{rule}:default"), cap).await,
            Some(own_default),
            "the rule's own default incident is found at the bound {cap}"
        );
        assert_eq!(
            lookup(&w, &format!("rule:{rule}:feedfacecafebeef"), cap).await,
            Some(own_hash),
            "a hash condition of the rule is found at the bound {cap}"
        );
    }
    // the group key is judged by its group id and finds the OLDEST row of its pile at every bound
    let oldest: Uuid = w
        .biz
        .query_one(
            "SELECT id FROM incidents WHERE title = 'group pile' ORDER BY started_at, id LIMIT 1",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    for cap in [500_i64, 7] {
        assert_eq!(
            lookup(&w, &format!("group:{GROUP}"), cap).await,
            Some(oldest),
            "a group key is not affected (bound {cap})"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_exclusion_takes_every_spelling_of_a_quoted_uuid_group_id_out_of_a_rule_keys_candidates()
 {
    // the stored text is a TEXT column: whatever spacing the writer used between the quoted key, the colon and the
    // quoted value, and whatever case the uuid is in, the row is left out of the rule key's candidates (the judge takes
    // none of them), so a pile of any of them cannot hide the rule's own incident
    let w = world().await;
    let spellings = [
        (
            "compact",
            format!(r#"'{{"group_id":"{GROUP}","rule_ids":["@RULE@"]}}'"#),
        ),
        (
            "spaced",
            format!(r#"'{{"group_id": "{GROUP}", "rule_ids": ["@RULE@"]}}'"#),
        ),
        (
            "space before the colon",
            format!(r#"'{{"group_id" : "{GROUP}","rule_ids":["@RULE@"]}}'"#),
        ),
        (
            "tab",
            format!("E'{{\"group_id\":\t\"{GROUP}\",\"rule_ids\":[\"@RULE@\"]}}'"),
        ),
        (
            "newline",
            format!("E'{{\"group_id\":\n\"{GROUP}\",\"rule_ids\":[\"@RULE@\"]}}'"),
        ),
        (
            "upper case",
            format!(
                r#"'{{"group_id":"{}","rule_ids":["@RULE@"]}}'"#,
                GROUP.to_uppercase()
            ),
        ),
        (
            "reversed keys",
            format!(r#"'{{"rule_ids":["@RULE@"],"group_id":"{GROUP}"}}'"#),
        ),
    ];
    for (n, (name, literal)) in (10_u32..).zip(spellings) {
        let rule = rule_of(n);
        group_pile(&w, 520, &literal.replace("@RULE@", &rule)).await;
        let own = row(
            &w,
            &json!({"rule_id": rule, "threshold": 80}).to_string(),
            300,
        )
        .await;
        for cap in [500_i64, 7] {
            assert_eq!(
                lookup(&w, &format!("rule:{rule}:default"), cap).await,
                Some(own),
                "{name}: found at the bound {cap}"
            );
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_row_the_judge_takes_is_still_a_candidate_whatever_it_says_about_a_group() {
    // soundness: the exclusion is for the rows whose `group_id` is a quoted UUID only. A row with no group id, a null,
    // a number, a word or a string that is not a uuid is taken by the judge for a rule key, so it is a candidate, even
    // behind a pile (here at the bound 7, with the pile of the other kind in front of it)
    let w = world().await;
    let variants = [
        ("no group id", String::new()),
        ("null", r#","group_id":null"#.to_string()),
        ("a number", r#","group_id":5"#.to_string()),
        ("a word", r#","group_id":"cpu""#.to_string()),
        ("a short uuid", format!(r#","group_id":"{}""#, &GROUP[..35])),
        ("a long uuid", format!(r#","group_id":"{GROUP}0""#)),
        ("an empty string", r#","group_id":"""#.to_string()),
        ("a nested object", r#","group_id":{"id":"x"}"#.to_string()),
    ];
    for (n, (name, group_part)) in (100_u32..).zip(variants) {
        let rule = rule_of(n);
        group_pile(
            &w,
            12,
            &format!(r#"jsonb_build_object('group_id', '{GROUP}', 'rule_ids', jsonb_build_array('{rule}'))::text"#),
        )
        .await;
        let metadata = format!(r#"{{"rule_id":"{rule}","threshold":80{group_part}}}"#);
        let own = row(&w, &metadata, 300).await;
        assert_eq!(
            lookup(&w, &format!("rule:{rule}:default"), 7).await,
            Some(own),
            "{name}: the judge takes it, so it stays a candidate"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_judge_still_refuses_a_group_row_whose_uuid_the_text_match_cannot_see() {
    // the exclusion is a text match, the judge is the arbiter: a uuid spelled with a JSON escape (one character of it
    // written as backslash, `u`, four hex digits) is not matched by the text, so the row stays a candidate, and the
    // judge decodes it, sees a uuid group id and refuses it for a rule key (the judge's guard is not redundant)
    let w = world().await;
    let rule = rule_of(300);
    let slash = char::from(92);
    let escaped = format!("{}{slash}u0062", &GROUP[..GROUP.len() - 1]);
    let metadata = format!(r#"{{"rule_id":"{rule}","group_id":"{escaped}"}}"#);
    let judged: bool = w
        .biz
        .query_one(
            "SELECT ($1::text::jsonb ->> 'group_id') \
                    ~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'",
            &[&metadata],
        )
        .await
        .unwrap()
        .get(0);
    assert!(judged, "the stored group id decodes to a uuid");
    row(&w, &metadata, 300).await;
    let own = row(&w, &json!({"rule_id": rule}).to_string(), 200).await;
    for cap in [500_i64, 7] {
        assert_eq!(
            lookup(&w, &format!("rule:{rule}:default"), cap).await,
            Some(own),
            "the escaped group row is a candidate and the judge refuses it (bound {cap})"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn pin_a_rule_row_that_carries_a_quoted_uuid_group_id_anywhere_is_not_a_candidate_for_a_rule_key()
 {
    // PIN (the residual of the exclusion, documented in `alert_eval/lookup.rs`): the exclusion is a text match, so a
    // row that spells the quoted pair NESTED, or twice with the last one not a uuid, is left out although the judge
    // (which reads the top-level key, the last one of a duplicate) would take it. No writer produces such a row (a
    // rule's metadata carries no `group_id`); if the exclusion ever reads the JSON, this test changes on purpose.
    let w = world().await;
    let rule = rule_of(200);
    let nested = row(
        &w,
        &format!(r#"{{"rule_id":"{rule}","extra":{{"group_id":"{GROUP}"}},"threshold":80}}"#),
        300,
    )
    .await;
    let twice = row(
        &w,
        &format!(
            r#"{{"rule_id":"{}","group_id":"{GROUP}","group_id":"x"}}"#,
            rule_of(201)
        ),
        300,
    )
    .await;
    // the judge alone (an unbounded text-only read) takes both: the test says what the candidate set loses
    let judged: Vec<Uuid> = w
        .biz
        .query(
            "SELECT id FROM incidents WHERE title = 'row' AND COALESCE(metadata_json::jsonb ->> 'group_id', '')
                 !~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' ORDER BY id",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert!(
        judged.contains(&nested) && judged.contains(&twice),
        "the judge takes both rows"
    );
    assert_eq!(lookup(&w, &format!("rule:{rule}:default"), 500).await, None);
    assert_eq!(
        lookup(&w, &format!("rule:{}:default", rule_of(201)), 500).await,
        None
    );
}

// ---------------------------------------------------------------------------
// Database tier: N-1, the one start-up read
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_schema_step_hands_back_the_one_read_and_the_evaluators_flag_follows_from_it() {
    // N-1: `apply_business_schema` makes the start-up read once, reports it and returns it: a database with the index
    // built reads `Settled`, a start-up that refused (above 2 000 open incidents), an absent index and an INVALID one
    // read `Possible`, with the count of open incidents in the read
    let w = world().await;
    let limits = StartupLimits::production();
    let url = w._db.url().to_string();
    let read = apply_business_schema(&url, "business", &limits)
        .await
        .unwrap();
    assert_eq!(
        read.map(|(_, absent, open)| (absent, open)),
        Some((false, 0)),
        "the index is built: settled"
    );
    assert_eq!(adoption_of(read), LegacyAdoption::Settled);
    super::einc3::refused_start_up(&w, 2_001).await;
    let read = apply_business_schema(&url, "business", &limits)
        .await
        .unwrap();
    match read {
        Some((true, true, open)) => {
            assert!(open >= 2_001, "the open incidents are counted: {open}")
        }
        other => panic!("the refused start-up reads absent with its count, not {other:?}"),
    }
    assert_eq!(adoption_of(read), LegacyAdoption::Possible);
    // the open incidents close, the next start builds the index: settled again
    //
    // VEZHA-29 S-RAW-1: ... only when the baseline is APPLIED again. The facility records the baseline once and a
    // later start applies nothing, so the inline build is no longer retried by every restart (the owner-run script,
    // or the down of the block, is the way: both are what the warning says). The start that follows the close finds
    // the index still absent and says so; forgetting the baseline's record (what the down of a block does) makes
    // the next start build it.
    w.biz
        .batch_execute("UPDATE incidents SET ended_at = NOW() WHERE title = 'pad'")
        .await
        .unwrap();
    let read = apply_business_schema(&url, "business", &limits)
        .await
        .unwrap();
    assert_eq!(
        read.map(|(_, absent, _)| absent),
        Some(true),
        "a start with nothing pending does not retry the inline build"
    );
    w.biz
        .batch_execute("DELETE FROM __diesel_schema_migrations WHERE version = '00000000000001'")
        .await
        .unwrap();
    let read = apply_business_schema(&url, "business", &limits)
        .await
        .unwrap();
    assert_eq!(
        read.map(|(_, absent, open)| (absent, open)),
        Some((false, 0))
    );
    // an INVALID index (a build that failed on a duplicate) is not the built one
    w.biz
        .batch_execute(
            "UPDATE pg_index SET indisvalid = false WHERE indexrelid = 'idx_incidents_one_open_per_alert'::regclass",
        )
        .await
        .unwrap();
    // (the start-up block drops an INVALID index and builds it again, so the read after the step says built; the
    // evaluator's flag is made from what the step read AFTER its schema transaction). VEZHA-29 S-RAW-1: the block
    // runs when the baseline is applied, so its record is forgotten first (see above)
    w.biz
        .batch_execute("DELETE FROM __diesel_schema_migrations WHERE version = '00000000000001'")
        .await
        .unwrap();
    let read = apply_business_schema(&url, "business", &limits)
        .await
        .unwrap();
    assert_eq!(
        adoption_of(read),
        LegacyAdoption::Settled,
        "the step repaired the index and read it"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_locked_incidents_table_costs_the_start_up_check_one_limit_and_both_users_are_told_possible()
 {
    // N-1, in the database tier on the PAUSED clock (the virtual time jumps while the runtime waits on the socket): the
    // check the schema step makes (`check_start_up_indexes`: the read, bounded, and the report) ends at ONE limit with
    // an unreadable answer; the evaluator's flag from that answer is `Possible`; the lock is held until it has given up
    let db = TestDb::create().await.expect("business database");
    let _fixture = crate::cluster_fixture::seed(&db).await;
    let reader = crate::connect_postgres(db.url(), "einc6-reader")
        .await
        .unwrap();
    let holder = crate::connect_postgres(db.url(), "einc6-holder")
        .await
        .unwrap();
    holder
        .batch_execute("DROP INDEX idx_incidents_one_open_per_alert")
        .await
        .unwrap();
    assert_eq!(
        adoption_of(check_start_up_indexes(&reader).await),
        LegacyAdoption::Possible,
        "the index is absent: possible (and the check, with no lock, answers)"
    );
    holder
        .batch_execute("BEGIN; LOCK TABLE incidents IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    tokio::time::pause();
    let started = tokio::time::Instant::now();
    let guard = START_UP_READ_LIMIT * 2;
    let read = tokio::time::timeout(guard, check_start_up_indexes(&reader))
        .await
        .expect("the check gave up at its limit, before twice the limit");
    assert_eq!(read, None, "the server did not answer: unreadable");
    assert!(started.elapsed() >= START_UP_READ_LIMIT);
    assert!(started.elapsed() < guard, "one limit, not two");
    assert_eq!(adoption_of(read), LegacyAdoption::Possible);
    tokio::time::resume();
    holder.batch_execute("ROLLBACK").await.unwrap();
    // and the same check against a free table answers again
    assert_eq!(
        check_start_up_indexes(&reader)
            .await
            .map(|(_, absent, _)| absent),
        Some(true)
    );
}

// ---------------------------------------------------------------------------
// E-INC-7 (F-QA6-1, F-QA6-2, F-QA6-3, F-QA6-5): plain tier
// ---------------------------------------------------------------------------

#[test]
fn e_inc_7_the_exclusion_matches_the_key_name_case_sensitively_in_the_same_literal() {
    // F-QA6-1: a jsonb key is case-sensitive and the judge reads `group_id` only, so `GROUP_ID` is not a group's key;
    // the pattern is `!~` with the hex digits in both cases, and it is still ONE literal, no new one
    // E-INC-8 (701.1): the statement is the adapter's typed query now, with the same operator (`!~`, declared with
    // `infix_operator!`)
    let (c, s) = (Uuid::nil(), Uuid::nil());
    let candidates = vezha_adapter_postgres::legacy_candidates_statement(c, s, "rule:x:d1", 500);
    let judge = vezha_adapter_postgres::legacy_judge_statement(vec![c], "rule:x:d1");
    let mut checks = Checks::default();
    checks.that(
        candidates.contains(r#""incidents"."metadata_json" !~ $39"#) && !candidates.contains("!~*"),
        "the exclusion is case-sensitive over the key name",
    );
    checks.that(
        candidates.contains(r#"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\""#),
        "and spells the hex digits in both cases (the judge's `~*` takes either)",
    );
    checks.that(
        !production().contains("LEGACY_INCIDENT_SQL")
            && format!("{candidates}{judge}").matches("group_id").count() == 3,
        "no text of the statement in the evaluator, the group id named three times as before",
    );
    checks.that(
        include_str!("../../alert_eval.rs").lines().count() <= 2_000,
        "alert_eval.rs stays within the 2 000 lines of the architecture gate",
    );
    checks.all_hold();
}

#[test]
fn e_inc_7_the_header_gives_the_order_of_operations_and_the_measured_waits() {
    // F-QA6-2 (the header said the failure is at the keying and said nothing of the order) and F-QA6-3 (the lock
    // figures were a quiet host's): the header names what the owner does and the QA's measured range
    let header = squeezed(
        &OWNER_SCRIPT
            .lines()
            .filter(|line| line.trim_start().starts_with("--"))
            .map(|line| line.trim_start().trim_start_matches('-'))
            .collect::<Vec<_>>()
            .join(" "),
    );
    let mut checks = Checks::default();
    for needle in [
        "(1) STOP the evaluator of the PREVIOUS release",
        "(2) run this script",
        "(3) START the new release",
        "at most THREE passes",
        "could not create unique index",
        "2.6 and 5.5 s at 1x, 6.7 and 7.8 s at 2x, 20.0 and 22.6 s at 4x",
        "No batching is needed with the evaluator stopped",
        "ADVISABLE from about 60000 open duplicates",
        "never drops anything",
    ] {
        checks.that(
            header.contains(needle),
            &format!("the header says `{needle}`"),
        );
    }
    checks.that(
        !header.contains("can still stop step 3") && !header.contains("5.6 s at 114458"),
        "the header no longer says the failure is at the keying, nor gives the quiet host's 5.6 s as the figure",
    );
    checks.all_hold();
}
