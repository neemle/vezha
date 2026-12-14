//! VEZHA-208 S7d-1 QA, PLAIN tier (no database): the SHAPE of the statements of the cluster-wide delivery history, which the plan test of the
//! database tier only sees through the planner.
//!
//! The planner chooses between the primary key and the new indexes by its statistics, and a statistic can be wrong (QA F-2: a channel id
//! the statistics list as hot and that has no row in the cluster made `cluster_id = $1 AND channel_id = $2 ORDER BY id DESC` walk the
//! primary key through the whole table, 106 641 blocks and 4.3 s at 5.1 million rows). The defence is the FORM of the statement: the
//! equalities are ranges of one value and the order starts with the columns of the index, so that no other index can give it. These tests
//! pin that form (the text diesel renders for the very builders the repository runs), so that a "simplification" back to equalities is red
//! without a 5-million-row table.

use uuid::Uuid;
use vezha_adapter_postgres::cluster_page_statement;
use vezha_application::LogCursor;

/// The statement with the table qualifier and the quotes taken out, the binds cut off: `SELECT .. WHERE (channel_id >= $1) AND .. ORDER BY ..`.
fn plain(statement: &str) -> String {
    statement
        .split(" -- binds: ")
        .next()
        .expect("a statement")
        .replace("\"notification_deliveries\".", "")
        .replace('"', "")
}

fn order_by(sql: &str) -> &str {
    let from = sql.find("ORDER BY ").expect("an ORDER BY") + "ORDER BY ".len();
    let to = sql[from..].find(" LIMIT").expect("a LIMIT") + from;
    &sql[from..to]
}

fn ids() -> (Uuid, Uuid) {
    (Uuid::from_u128(0xc1), Uuid::from_u128(0xc2))
}

#[test]
fn the_page_of_one_channel_has_both_ids_as_ranges_and_the_order_of_the_channel_cluster_index() {
    let (cluster, channel) = ids();
    for (cursor, order, id_filter) in [
        (
            LogCursor::Newest,
            "channel_id ASC, cluster_id ASC, id DESC",
            None,
        ),
        (
            LogCursor::Before(7),
            "channel_id ASC, cluster_id ASC, id DESC",
            Some("id < $5"),
        ),
        (
            LogCursor::After(7),
            "channel_id DESC, cluster_id DESC, id ASC",
            Some("id > $5"),
        ),
    ] {
        let sql = plain(&cluster_page_statement(cluster, Some(channel), cursor, 50));
        assert_eq!(order_by(&sql), order, "{cursor:?}: {sql}");
        for part in [
            "channel_id >= $1",
            "channel_id <= $2",
            "cluster_id >= $3",
            "cluster_id <= $4",
        ] {
            assert!(sql.contains(part), "{cursor:?}: `{part}` is not in: {sql}");
        }
        // no equality on either id: with one the planner may drop it from the order and walk the primary key
        for equality in ["channel_id = $", "cluster_id = $"] {
            assert!(
                !sql.contains(equality),
                "{cursor:?}: `{equality}` is in: {sql}"
            );
        }
        if let Some(part) = id_filter {
            assert!(sql.contains(part), "{cursor:?}: `{part}` is not in: {sql}");
        } else {
            assert!(!sql.contains("id < $") && !sql.contains("id > $"), "{sql}");
        }
        assert!(sql.contains("LIMIT"), "{sql}");
    }
}

#[test]
fn the_page_of_the_whole_cluster_has_the_cluster_as_a_range_and_the_order_of_the_cluster_index() {
    let (cluster, _) = ids();
    for (cursor, order) in [
        (LogCursor::Newest, "cluster_id ASC, id DESC"),
        (LogCursor::Before(7), "cluster_id ASC, id DESC"),
        (LogCursor::After(7), "cluster_id DESC, id ASC"),
    ] {
        let sql = plain(&cluster_page_statement(cluster, None, cursor, 50));
        assert_eq!(order_by(&sql), order, "{cursor:?}: {sql}");
        assert!(
            sql.contains("cluster_id >= $1") && sql.contains("cluster_id <= $2"),
            "{cursor:?}: {sql}"
        );
        assert!(!sql.contains("cluster_id = $"), "{cursor:?}: {sql}");
        // (the select list names the column; the condition and the order do not)
        let condition = &sql[sql.find(" WHERE ").expect("a WHERE")..];
        assert!(!condition.contains("channel_id"), "{cursor:?}: {sql}");
    }
}

/// The text of the statement that starts with `head` up to its `;`, white space folded.
fn statement_after(text: &str, head: &str) -> String {
    let from = text
        .find(head)
        .unwrap_or_else(|| panic!("`{head}` is not in the text"));
    let to = text[from..].find(';').expect("a statement ends with ;") + from;
    text[from..to]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// F-4: the owner-run `CONCURRENTLY` script of the two indexes has the start-up script's definitions word for word (it only adds the
/// keyword), so building them by either route gives the same index and the start-up `IF NOT EXISTS` finds the one built by the other.
#[test]
fn the_owner_run_concurrent_script_defines_the_two_indexes_exactly_as_the_start_up_script_does() {
    // VEZHA-29 S-RAW-1: the start-up script is the baseline migration; the owner-run script is the `up.sql` of two migrations (one
    // CONCURRENTLY statement each), the down is theirs
    const SCHEMA: &str = include_str!("../migrations/business/00000000000001_baseline/up.sql");
    const RUNBOOK: &str = concat!(
        include_str!(
            "../migrations/business/00000000000004_notification_deliveries_s7d1_cluster_id_index/up.sql"
        ),
        include_str!(
            "../migrations/business/00000000000005_notification_deliveries_s7d1_channel_cluster_index/up.sql"
        )
    );
    const DOWN: &str = concat!(
        include_str!(
            "../migrations/business/00000000000005_notification_deliveries_s7d1_channel_cluster_index/down.sql"
        ),
        include_str!(
            "../migrations/business/00000000000004_notification_deliveries_s7d1_cluster_id_index/down.sql"
        )
    );
    for name in [
        "idx_notification_deliveries_cluster_id",
        "idx_notification_deliveries_channel_cluster",
    ] {
        let startup = statement_after(SCHEMA, &format!("CREATE INDEX IF NOT EXISTS {name}"));
        let owner = statement_after(
            RUNBOOK,
            &format!("CREATE INDEX CONCURRENTLY IF NOT EXISTS {name}"),
        );
        assert_eq!(
            owner.replace(" CONCURRENTLY", ""),
            startup,
            "{name}: the two definitions differ"
        );
        assert!(
            startup.contains("WHERE cluster_id IS NOT NULL"),
            "{name}: a partial index: {startup}"
        );
        assert!(
            DOWN.contains(&format!("DROP INDEX CONCURRENTLY IF EXISTS {name};")),
            "{name}: the down script drops it (S-RAW-1b: CONCURRENTLY, no lock that stops a writer)"
        );
    }
    // and the script builds nothing else
    let statements = RUNBOOK.lines().filter(|l| !l.starts_with("--"));
    assert_eq!(
        statements
            .clone()
            .filter(|l| l.starts_with("CREATE INDEX"))
            .count(),
        2
    );
    assert!(
        statements
            .clone()
            .all(|l| !l.contains("BEGIN") && !l.contains("COMMIT")),
        "CREATE INDEX CONCURRENTLY cannot run inside a transaction"
    );
}

/// The down is the two drops and nothing else, newest migration first. VEZHA-29 S-RAW-1: it is the `down.sql` of two migrations now (the old
/// script was one transaction with its own `BEGIN` and `COMMIT`: the facility wraps a down in the transaction itself, and a `COMMIT` of the
/// script's own would end it early, so neither is there any more; the two-migration split exists because a CONCURRENTLY build is one statement).
#[test]
fn the_down_is_the_two_drops_and_nothing_else() {
    const DOWN: &str = concat!(
        include_str!(
            "../migrations/business/00000000000005_notification_deliveries_s7d1_channel_cluster_index/down.sql"
        ),
        include_str!(
            "../migrations/business/00000000000004_notification_deliveries_s7d1_cluster_id_index/down.sql"
        )
    );
    let statements: Vec<&str> = DOWN
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("--"))
        .collect();
    assert_eq!(
        statements,
        [
            "DROP INDEX CONCURRENTLY IF EXISTS idx_notification_deliveries_channel_cluster;",
            "DROP INDEX CONCURRENTLY IF EXISTS idx_notification_deliveries_cluster_id;",
        ]
    );
}

#[test]
fn a_limit_is_always_bound_and_never_beyond_the_maximum() {
    let (cluster, channel) = ids();
    for limit in [0, 1, 50, 200, 201, u32::MAX] {
        for channel in [None, Some(channel)] {
            let statement = cluster_page_statement(cluster, channel, LogCursor::Newest, limit);
            let bound = statement
                .split(" -- binds: ")
                .nth(1)
                .expect("the binds")
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .split(", ")
                .last()
                .expect("a last bind")
                .to_string();
            let bound: i64 = bound.parse().expect("the limit is the last bind");
            assert!(
                (1..=200).contains(&bound) && bound == i64::from(limit.clamp(1, 200)),
                "limit {limit} was bound as {bound}: {statement}"
            );
        }
    }
}
