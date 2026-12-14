//! VEZHA-29 S-RAW-1b QA: the connection strings a production operator may have today, against the two normalisers the start-up now has (the
//! in-tree one that every service used for the schema step before S-RAW-1 and still uses for its pools, and the adapter's that the migrator
//! dials with). A string the in-tree pool dials must reach the migrator as the same target; where the two differ the table is printed.
//! Plain tests, no database.

use std::str::FromStr;

use crate::normalize_pg_connection_string;
use vezha_adapter_postgres::normalize_connection_string;

/// Shapes beyond the S-RAW-1 QA's 26 (those are in `startup_sraw1_qa_tests`): the trailing `?` and `&` of a template, Npgsql spellings the
/// stack files may carry, percent-encoded passwords, IPv6, a socket path, several hosts, option keys.
const MORE: &[&str] = &[
    "postgres://vezha:secret@postgres/vezha?",
    "postgres://vezha:secret@postgres/vezha?sslmode=disable&",
    "postgres://vezha:secret@postgres:5432/vezha?",
    "postgresql://vezha:secret@postgres/vezha?",
    "postgres://vezha:secret@postgres/vezha?&",
    "postgres://vezha:secret@postgres/vezha??",
    "postgres://vezha:secret@postgres/vezha#",
    "postgres://vezha:p%40ss%3Bword@postgres/vezha",
    "postgres://vezha:p%40ss@postgres:5432/vezha?application_name=vezha&connect_timeout=10",
    "postgres://vezha@postgres/vezha",
    "postgres://postgres/vezha",
    "postgres://vezha:secret@[::1]:5432/vezha",
    "postgres://vezha:secret@postgres:5432/vezha?options=-c%20statement_timeout%3D5000",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=secret;",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=secret;;",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=secret; ",
    " Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=secret",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=secret;Include Error Detail=true",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=secret;Command Timeout=30;Timeout=15",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=secret;Application Name=vezha",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=secret;Search Path=public",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=secret;Pooling=false",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=secret;Minimum Pool Size=1;Maximum Pool Size=50;Connection Idle Lifetime=300",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=secret;Keepalive=30;Tcp Keepalive=true",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=secret;Trust Server Certificate=true",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=secret;SSL Mode=Prefer;Trust Server Certificate=true",
    "Host=[::1];Port=5432;Database=vezha;Username=vezha;Password=secret",
    "Host=/var/run/postgresql;Database=vezha;Username=vezha",
    "Host=a,b;Port=5432;Database=vezha;Username=vezha;Password=secret",
    "Host=postgres:5432;Database=vezha;Username=vezha;Password=secret",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=\"\"",
    "Host=postgres;Port=0;Database=vezha;Username=vezha;Password=secret",
    "Host=postgres;Port=70000;Database=vezha;Username=vezha;Password=secret",
    "Host=postgres;Port=5432;Database=vezha db;Username=vezha;Password=secret",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=secret;Unknown Key=1",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=secret;Host=other",
];

#[test]
fn qb_every_string_the_in_tree_normaliser_takes_names_the_same_target_for_the_migrator_and_the_table_is_printed()
 {
    let mut disagreements = Vec::new();
    let mut table = Vec::new();
    for raw in MORE {
        let old = normalize_pg_connection_string(raw).map_err(|e| e.to_string());
        let new = normalize_connection_string(raw).map_err(|e| e.to_string());
        let old_parses = old
            .as_ref()
            .ok()
            .map(|s| tokio_postgres::Config::from_str(s).is_ok());
        let new_parses = new
            .as_ref()
            .ok()
            .map(|s| tokio_postgres::Config::from_str(s).is_ok());
        let verdict = |r: &Result<String, String>, p: Option<bool>| match (r, p) {
            (Ok(_), Some(true)) => "dials",
            (Ok(_), _) => "normalised but the driver cannot parse it",
            (Err(_), _) => "refused",
        };
        table.push(format!(
            "{raw:?}\n      in-tree: {}   migrator: {}",
            verdict(&old, old_parses),
            verdict(&new, new_parses)
        ));
        match (&old, &new) {
            (Ok(a), Ok(b)) if a == b => {}
            (Err(_), Err(_)) => {}
            _ => disagreements.push(format!(
                "{raw:?}\n    in-tree : {old:?}\n    migrator: {new:?}"
            )),
        }
    }
    eprintln!("qb strings ({}):\n  {}", MORE.len(), table.join("\n  "));
    // The invariant that matters for an upgrade: whatever the in-tree normaliser TAKES, the migrator takes too and to the same target.
    let worse: Vec<&String> = disagreements
        .iter()
        .filter(|d| !d.contains("in-tree : Err"))
        .collect();
    assert!(
        worse.is_empty(),
        "the in-tree normaliser takes a string that the migrator refuses or reads differently ({} of {}):\n{}",
        worse.len(),
        MORE.len(),
        worse
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    );
    eprintln!(
        "qb: {} strings the migrator takes that the in-tree normaliser refuses (a start that stops later at the pool): {}",
        disagreements.len() - worse.len(),
        disagreements.len() - worse.len()
    );
}
