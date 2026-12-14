//! VEZHA-29 S-RAW-1 QA: the schema step used to dial the database with the BACKEND's normaliser of the `.NET` connection form
//! (`normalize_pg_connection_string`); the migrator dials with the ADAPTER's (`normalize_connection_string`). The two are written twice. A
//! string the old start-up accepted must be accepted by the migrator and name the same server, user, database, port and password, or a
//! release starts against a different database (or not at all) than the pool that follows it. Plain tests, no database.

use crate::normalize_pg_connection_string;
use vezha_adapter_postgres::normalize_connection_string;

/// The shapes the deployments write: the five keys of the stack, the keys of a hand-written string, the spellings of a password that needs
/// quoting, the URL form, and the spellings that are refused (they must be refused by BOTH, in the same way).
const STRINGS: &[&str] = &[
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=secret",
    "Host=postgres;Database=vezha;Username=vezha;Password=secret;",
    "host=db.internal;port=6543;database=vezha_metrics;username=vezha;password=s3cr3t!",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=p w d",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=it's",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=back\\slash",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password='quoted;semi'",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=\"double;quoted\"",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=a=b=c",
    "Server=postgres;Port=5432;Database=vezha;User Id=vezha;Password=secret",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=secret;Pooling=true;Maximum Pool Size=20;Timeout=15",
    "HOST=postgres;PORT=5432;DATABASE=vezha;USERNAME=vezha;PASSWORD=secret",
    "Host = postgres ; Port = 5432 ; Database = vezha ; Username = vezha ; Password = secret",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha",
    "Host=postgres;Port=5432;Username=vezha;Password=secret",
    "Host=postgres;Port=5432;Database=vezha;Password=secret",
    "Port=5432;Database=vezha;Username=vezha;Password=secret",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=secret;SSL Mode=Require",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=secret;SSL Mode=Disable",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=secret;Encrypt=true",
    "Host=postgres;Port=5432;Database=vezha;Username=vezha;Password=pa;ss",
    "postgres://vezha:secret@postgres:5432/vezha",
    "postgresql://vezha:secret@postgres/vezha?application_name=x",
    "postgres://vezha:secret@postgres:5432/vezha?sslmode=disable",
    "",
    "not a connection string",
];

#[test]
fn every_string_the_old_schema_step_took_names_the_same_target_for_the_migrator() {
    let mut differences = Vec::new();
    for raw in STRINGS {
        let old = normalize_pg_connection_string(raw).map_err(|e| e.to_string());
        let new = normalize_connection_string(raw).map_err(|e| e.to_string());
        match (&old, &new) {
            (Ok(a), Ok(b)) if a == b => {}
            (Err(_), Err(_)) => {}
            _ => differences.push(format!("{raw:?}\n    old: {old:?}\n    new: {new:?}")),
        }
    }
    assert!(
        differences.is_empty(),
        "the two normalisers disagree on {} of {} strings:\n{}",
        differences.len(),
        STRINGS.len(),
        differences.join("\n")
    );
}
