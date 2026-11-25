//! "Does this string literal look like SQL?" Heuristic and name-based by design (rulebook 202.10, NAMED
//! RESIDUAL): it finds the obvious sites and none of the laundered ones; section 803 review stays the control.
//!
//! A literal is SQL-shaped when its first word is an UPPERCASE statement verb and it then holds a second SQL
//! keyword (`SELECT x FROM`, `INSERT INTO`, `UPDATE t SET`, ...); a few single-word statements (`BEGIN`,
//! `COMMIT`, `ROLLBACK`, `VACUUM`, ...) count when they are the whole literal; `SELECT 1` / `SELECT now()` count.
//! Lowercase or Title-case words are prose ("select a server from the list") and never match, which also
//! keeps `.expect("insert a server")` out.

const VERBS: &[&str] = &[
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "WITH",
    "CREATE",
    "ALTER",
    "DROP",
    "TRUNCATE",
    "VACUUM",
    "ANALYZE",
    "REINDEX",
    "BEGIN",
    "COMMIT",
    "ROLLBACK",
    "SAVEPOINT",
    "SET",
    "LOCK",
    "LISTEN",
    "NOTIFY",
    "COPY",
    "EXPLAIN",
    "GRANT",
    "REVOKE",
    "CALL",
    "DO",
];

/// Statements that are a whole literal on their own.
const SINGLE_WORD: &[&str] = &[
    "BEGIN", "COMMIT", "ROLLBACK", "VACUUM", "ANALYZE", "REINDEX", "TRUNCATE",
];

const KEYWORDS: &[&str] = &[
    "FROM",
    "INTO",
    "SET",
    "TABLE",
    "INDEX",
    "AS",
    "WHERE",
    "VALUES",
    "JOIN",
    "SCHEMA",
    "VIEW",
    "EXTENSION",
    "SEQUENCE",
    "TYPE",
    "FUNCTION",
    "TRIGGER",
    "DATABASE",
    "ROLE",
    "CONFLICT",
    "RETURNING",
    "UNIQUE",
    "POLICY",
    "TO",
    "ONLY",
    "SESSION",
    "LOCAL",
    "TRANSACTION",
    "ISOLATION",
    "SAVEPOINT",
    "CHANNEL",
    "STDIN",
    "STDOUT",
    "ANALYZE",
    "VERBOSE",
    "PARTITION",
    "IF",
    "CONCURRENTLY",
    "EXISTS",
];

pub fn is_sql(literal: &str) -> bool {
    let text = literal.trim_start();
    let first: String = text
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .collect();
    if first.is_empty() || !first.chars().all(|c| c.is_ascii_uppercase()) {
        return false;
    }
    let rest = &text[first.len()..];
    if rest
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return false;
    }
    let words: Vec<String> = rest
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .map(|w| w.to_ascii_uppercase())
        .collect();
    if first == "ON" {
        return words.first().is_some_and(|w| w == "CONFLICT");
    }
    if !VERBS.contains(&first.as_str()) {
        return false;
    }
    if words.is_empty() {
        return SINGLE_WORD.contains(&first.as_str());
    }
    if words
        .iter()
        .any(|w| KEYWORDS.contains(&w.as_str()) || w == "SELECT")
    {
        return true;
    }
    if first == "SELECT" {
        // SELECT 1 / SELECT now() / SELECT pg_advisory_lock($1)
        let body = rest.trim_start();
        let head: String = body
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let after = &body[head.len()..];
        return head.chars().next().is_some_and(|c| c.is_ascii_digit()) || after.starts_with('(');
    }
    // `ON CONFLICT` fragments and such start with ON, handled above; `SET search_path = ...`.
    first == "SET" && rest.contains('=')
}

#[cfg(test)]
mod tests {
    use super::is_sql;

    #[test]
    fn sql_shapes() {
        assert!(is_sql("SELECT id FROM users WHERE id = $1"));
        assert!(is_sql("  \n  INSERT INTO t (a) VALUES ($1)"));
        assert!(is_sql("UPDATE t SET a = 1"));
        assert!(is_sql("DELETE FROM t"));
        assert!(is_sql("WITH x AS (SELECT 1) SELECT * FROM x"));
        assert!(is_sql("CREATE TABLE IF NOT EXISTS t (a int)"));
        assert!(is_sql("ALTER TABLE t ADD COLUMN b int"));
        assert!(is_sql("DROP INDEX i"));
        assert!(is_sql("ON CONFLICT (id) DO NOTHING"));
        assert!(is_sql("SELECT 1"));
        assert!(is_sql("SELECT now()"));
        assert!(is_sql("COMMIT"));
        assert!(is_sql("VACUUM"));
        assert!(is_sql("SET search_path = a"));
        assert!(is_sql("SELECT pg_advisory_lock($1)"));
    }

    #[test]
    fn prose_is_not_sql() {
        assert!(!is_sql("select a server from the list"));
        assert!(!is_sql("Select a server from the list"));
        assert!(!is_sql("insert a server"));
        assert!(!is_sql("SELECTED FROM"));
        assert!(!is_sql("DELETE"));
        assert!(!is_sql("SET the value"));
        assert!(!is_sql("DOCUMENT FROM x"));
        assert!(!is_sql(""));
        assert!(!is_sql("vezha.cmd.{id}"));
        assert!(!is_sql("UPDATE failed"));
    }
}
