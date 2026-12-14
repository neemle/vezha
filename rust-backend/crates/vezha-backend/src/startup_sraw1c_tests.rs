//! VEZHA-29 S-RAW-1c: what the start-up says when the schema step is refused because the connection is not a direct one (QB-2), and what an
//! operator reads when the role of a service may not change the schema (QB-10). Plain tests, no database: the mapping of the adapter's error
//! to the start-up's words.

use vezha_adapter_postgres::MigrateError;

use crate::startup::migration_failure;

#[test]
fn a_pooler_refusal_says_the_pooler_and_never_blames_another_start_or_session() {
    let text = format!(
        "{:#}",
        migration_failure(
            "business",
            "the schema script",
            MigrateError::Pooler(
                "two connections of the migrator ran on ONE server backend (7): a connection pooler ..".into()
            ),
        )
    );
    assert!(
        text.contains("failed to ensure business database schema")
            && text.contains("needs a direct connection")
            && text.contains("ONE server backend (7)"),
        "{text}"
    );
    // the S-RAW-1b QA's finding: the refusal was worded as the lock's ("another start or session holds it"), which sends the operator to the
    // wrong place (a lock nobody holds) while the cause is the address of the database
    assert!(
        !text.contains("another start or session") && !text.contains("start-up lock"),
        "{text}"
    );
}

#[test]
fn a_role_that_may_not_change_the_schema_is_told_what_the_message_of_the_server_says() {
    // QB-10: the business API runs the schema step at start since S-RAW-1. A role without the right to create a table (the bookkeeping
    // table of the migrator) or to alter one is refused by the SERVER; the start-up passes the server's words through, under the words it
    // always used for a failed schema step, so an operator searches for "failed to ensure business database schema".
    let harness = format!(
        "{:#}",
        migration_failure(
            "business",
            "the schema script",
            MigrateError::Harness("permission denied for schema public".into()),
        )
    );
    assert!(
        harness.contains("failed to ensure business database schema")
            && harness.contains("permission denied for schema public"),
        "{harness}"
    );
    let migration = format!(
        "{:#}",
        migration_failure(
            "business",
            "the schema script",
            MigrateError::Migration {
                name: "00000000000004_notification_deliveries_s7d1_cluster_id_index".into(),
                // the words measured against a real server (adapter test `qb10_..`): diesel's own prefix, then the server's
                cause: "Failed to run 00000000000004_notification_deliveries_s7d1_cluster_id_index with: must be owner of table notification_deliveries".into(),
            },
        )
    );
    assert!(
        migration.contains("failed to ensure business database schema")
            && migration.contains("00000000000004_notification_deliveries_s7d1_cluster_id_index")
            && migration.contains("must be owner of table notification_deliveries"),
        "{migration}"
    );
}
