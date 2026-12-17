//! VEZHA-34 D5 QA: the two shapes of an alert rule, and the manual sync between them.
//!
//! D5 keeps TWO types for one table: `vezha_domain::entities::AlertRule` (the stored row, 15 fields, `created_at` included: what
//! the HTTP layer reads with `SELECT *` and `alert_rule_from_row`) and `vezha_domain::alerting::EvaluatorRule` (the 14 columns the
//! evaluator's own `SELECT` in `alert_eval::load_rules` names). Nothing but a person keeps them in step: a column added to the
//! table and to one side only compiles, runs, and is silently missing from the other. These tests make that drift loud:
//!
//! * the entity is exactly the evaluator's rule plus `created_at`, last, in the same order;
//! * the evaluator's `SELECT` names exactly the fields of its rule, in order, and its mapper reads each field from the column
//!   of the same name;
//! * `alert_rule_from_row` builds every field of the entity from the column of the same name;
//! * (database tier) the table `alert_rules` has exactly the columns of the entity.
//!
//! The comparisons are over the TEXT of the declarations (the same technique as `entities_tests`), so a field added to one
//! side without the other fails here with the two lists in the message.

use std::collections::BTreeSet;

const ENTITIES: &str = include_str!("../../vezha-domain/src/entities.rs");
const ALERTING: &str = include_str!("../../vezha-domain/src/alerting.rs");
const ALERT_EVAL: &str = include_str!("alert_eval.rs");
const CONVERT: &str = include_str!("http/dto/convert.rs");

/// The field names of `pub struct NAME { .. }`, in order.
fn struct_fields(src: &str, name: &str) -> Vec<String> {
    // (the sources are read as LF: a CRLF checkout holds `}\r\n`, and the markers below are line breaks)
    let src = &src.replace("\r\n", "\n");
    let head = format!("pub struct {name} {{");
    let start = src
        .find(&head)
        .unwrap_or_else(|| panic!("no `{head}` in the source"))
        + head.len();
    let body = &src[start..];
    let end = body.find("\n}").expect("the struct is closed");
    body[..end]
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with("#["))
        .map(|l| {
            let l = l.strip_prefix("pub(crate) ").unwrap_or(l);
            let l = l.strip_prefix("pub ").unwrap_or(l);
            l.split(':').next().unwrap().trim().to_string()
        })
        .collect()
}

/// The columns of the evaluator's `SELECT .. FROM alert_rules WHERE cluster_id = $1`, in order.
fn evaluator_select_columns(src: &str) -> Vec<String> {
    let src = &src.replace("\r\n", "\n");
    let from = src
        .find("FROM alert_rules WHERE cluster_id = $1")
        .expect("the evaluator's rule SELECT");
    let select = src[..from].rfind("\"SELECT ").expect("its SELECT") + "\"SELECT ".len();
    src[select..from]
        .replace(['\\', '\n'], " ")
        .split(',')
        .map(|c| c.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|c| !c.is_empty())
        .collect()
}

/// For `NAME { f: row.get("col"), g, .. }` in the text of one function: `(field, column)` pairs in order. A field written
/// without a value (`warn_threshold,`) is read from the column of its own name by the `let` above the literal; the caller
/// passes the names of those columns it expects (`lets`).
fn literal_pairs(func: &str, literal: &str) -> Vec<(String, String)> {
    let head = format!("{literal} {{");
    let start = func.find(&head).unwrap_or_else(|| panic!("no `{head}`")) + head.len();
    let body = &func[start..];
    let end = body
        .find("\n    }")
        .or_else(|| body.find("\n        }"))
        .expect("literal closed");
    let mut pairs = Vec::new();
    let mut current: Option<(String, String)> = None;
    for line in body[..end].lines().map(str::trim).filter(|l| !l.is_empty()) {
        // a new field starts at `name:` or `name,`
        let is_new = line.split([':', ',']).next().is_some_and(|n| {
            !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }) && (line.contains(':') || line.ends_with(','))
            && !line.starts_with('.');
        if is_new {
            if let Some(p) = current.take() {
                pairs.push(p);
            }
            let field = line.split([':', ',']).next().unwrap().to_string();
            current = Some((field, String::new()));
        }
        if let Some((_, col)) = current.as_mut() {
            // `get("col")` is also the tail of `try_get("col")`: one scan finds both
            if let Some(at) = line.find("get(\"") {
                let rest = &line[at + "get(\"".len()..];
                col.push_str(rest.split('"').next().unwrap());
            }
        }
    }
    if let Some(p) = current.take() {
        pairs.push(p);
    }
    pairs
}

fn function_text(src: &str, signature: &str) -> String {
    let src = &src.replace("\r\n", "\n");
    let start = src
        .find(signature)
        .unwrap_or_else(|| panic!("no `{signature}`"));
    let rest = &src[start..];
    // up to the next top-level item
    let end = rest[1..]
        .find("\n}\n")
        .map(|e| e + 3)
        .expect("the function is closed");
    rest[..end].to_owned()
}

/// The relation the dev intends: entity = evaluator fields, then `created_at`. `None` when it holds.
fn relation_problem(entity: &[String], evaluator: &[String]) -> Option<String> {
    let mut expected: Vec<String> = evaluator.to_vec();
    expected.push("created_at".to_string());
    if entity == expected.as_slice() {
        None
    } else {
        Some(format!(
            "the stored rule must be the evaluator's rule plus `created_at` (last):\n  entity    {entity:?}\n  evaluator {evaluator:?}\n  expected  {expected:?}"
        ))
    }
}

#[test]
fn qa_the_stored_rule_is_the_evaluators_rule_plus_created_at() {
    let entity = struct_fields(ENTITIES, "AlertRule");
    let evaluator = struct_fields(ALERTING, "EvaluatorRule");
    assert_eq!(entity.len(), 15, "{entity:?}");
    assert_eq!(evaluator.len(), 14, "{evaluator:?}");
    if let Some(p) = relation_problem(&entity, &evaluator) {
        panic!("{p}");
    }
}

#[test]
fn qa_the_evaluators_select_names_exactly_the_fields_of_its_rule_in_order() {
    let evaluator = struct_fields(ALERTING, "EvaluatorRule");
    let columns = evaluator_select_columns(ALERT_EVAL);
    assert_eq!(
        columns, evaluator,
        "the columns of `load_rules`' SELECT and the fields of `EvaluatorRule` differ"
    );
    // and the mapper reads every field from the column of its own name, in the declared order
    let load = function_text(ALERT_EVAL, "async fn load_rules(");
    let pairs = literal_pairs(&load, "EvaluatorRule");
    let fields: Vec<String> = pairs.iter().map(|(f, _)| f.clone()).collect();
    assert_eq!(fields, evaluator, "the literal in `load_rules`");
    for (field, col) in &pairs {
        assert_eq!(
            field, col,
            "`load_rules` reads the field `{field}` from the column `{col}`"
        );
    }
}

#[test]
fn qa_the_row_mapper_of_the_stored_rule_reads_every_field_of_the_entity_from_its_column() {
    let entity = struct_fields(ENTITIES, "AlertRule");
    let func = function_text(CONVERT, "pub(crate) fn alert_rule_from_row(");
    let pairs = literal_pairs(&func, "AlertRule");
    let fields: Vec<String> = pairs.iter().map(|(f, _)| f.clone()).collect();
    assert_eq!(fields, entity, "the literal of `alert_rule_from_row`");
    for (field, col) in &pairs {
        if col.is_empty() {
            // `warn_threshold,` / `crit_threshold,`: read by `read_int_column(row, "<field>")` above the literal
            assert!(
                func.contains(&format!("read_int_column(row, \"{field}\")")),
                "`{field}` has no value and no `read_int_column` above"
            );
        } else {
            assert_eq!(
                field, col,
                "`alert_rule_from_row` reads `{field}` from `{col}`"
            );
        }
    }
}

#[test]
fn qa_the_drift_checks_themselves_go_red_on_a_column_added_to_one_side() {
    let s = |l: &[&str]| l.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let evaluator = s(&["id", "user_id", "metric_key"]);
    let entity = s(&["id", "user_id", "metric_key", "created_at"]);
    assert_eq!(relation_problem(&entity, &evaluator), None);
    // a column added to the entity only
    let wider = s(&["id", "user_id", "metric_key", "silenced", "created_at"]);
    assert!(relation_problem(&wider, &evaluator).is_some());
    // a column added to the evaluator only
    let evaluator_wider = s(&["id", "user_id", "metric_key", "silenced"]);
    assert!(relation_problem(&entity, &evaluator_wider).is_some());
    // created_at not last
    let misplaced = s(&["id", "created_at", "user_id", "metric_key"]);
    assert!(relation_problem(&misplaced, &evaluator).is_some());
    // the field readers parse the real declarations (not an empty list that would compare equal to an empty list)
    assert_eq!(
        struct_fields(ENTITIES, "GeoBlock"),
        s(&["id", "customer_id", "level", "code", "created_at"])
    );
    assert_eq!(
        evaluator_select_columns("x \"SELECT a, \\\n b FROM alert_rules WHERE cluster_id = $1\""),
        s(&["a", "b"])
    );
    let lit = literal_pairs(
        "T {\n        a: r.get(\"a\"),\n        b: r\n            .try_get(\"c\")\n            .ok(),\n        d,\n    }\n",
        "T",
    );
    assert_eq!(
        lit,
        vec![
            ("a".to_string(), "a".to_string()),
            ("b".to_string(), "c".to_string()),
            ("d".to_string(), String::new())
        ]
    );
}

/// The table has exactly the entity's columns: a column added by a migration and not to the entity (or the reverse) is seen
/// here, where the unit tests above cannot see the database.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_database_the_alert_rules_table_has_exactly_the_columns_of_the_entity() {
    use crate::connect_postgres;
    use crate::pg_test_harness::TestDb;
    let db = TestDb::create().await.expect("a test database");
    let client = connect_postgres(db.url(), "qa-d5-entity-sync")
        .await
        .expect("connect to the test database");
    let rows = client
        .query(
            "SELECT column_name FROM information_schema.columns \
             WHERE table_schema = current_schema() AND table_name = 'alert_rules'",
            &[],
        )
        .await
        .expect("the columns of alert_rules");
    let table: BTreeSet<String> = rows.iter().map(|r| r.get::<_, String>(0)).collect();
    let entity: BTreeSet<String> = struct_fields(ENTITIES, "AlertRule").into_iter().collect();
    assert_eq!(table, entity, "alert_rules and the entity AlertRule differ");
    // and the evaluator's SELECT really runs against the table (every column it names exists)
    let evaluator = evaluator_select_columns(ALERT_EVAL);
    let sql = format!(
        "SELECT {} FROM alert_rules WHERE false",
        evaluator.join(", ")
    );
    client
        .query(sql.as_str(), &[])
        .await
        .expect("the evaluator's columns exist");
}
