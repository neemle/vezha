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

/// Utility statements that take one object name (`VACUUM metric_samples`, `LISTEN vezha_events`).
const UTILITY_ONE_NAME: &[&str] = &[
    "VACUUM", "ANALYZE", "REINDEX", "TRUNCATE", "LISTEN", "UNLISTEN", "NOTIFY", "LOCK", "REFRESH",
    "CLUSTER",
];

/// What `SELECT <this>` can start with without a FROM: a SQL keyword value or function.
const SELECT_VALUE_WORDS: &[&str] = &[
    "CURRENT_DATE",
    "CURRENT_TIME",
    "CURRENT_TIMESTAMP",
    "CURRENT_USER",
    "CURRENT_SCHEMA",
    "LOCALTIMESTAMP",
    "LOCALTIME",
    "NULL",
    "TRUE",
    "FALSE",
    "DISTINCT",
    "COUNT",
    "NOT",
    "CASE",
    "CAST",
    "COALESCE",
    "EXISTS",
];

/// Words that start prose after `from` / `into`: `delete from the list`.
const PROSE_WORDS: &[&str] = &[
    "the", "a", "an", "this", "that", "these", "those", "your", "my", "our", "any", "each", "all",
    "list", "menu", "dropdown", "which", "here", "there",
];

/// Drop leading whitespace, `-- line` comments and `/* block */` comments.
fn strip_leading_comments(mut text: &str) -> &str {
    loop {
        text = text.trim_start();
        if let Some(rest) = text.strip_prefix("--") {
            text = rest.split_once('\n').map_or("", |(_, tail)| tail);
        } else if let Some(rest) = text.strip_prefix("/*") {
            text = rest.split_once("*/").map_or("", |(_, tail)| tail);
        } else {
            return text;
        }
    }
}

pub fn is_sql(literal: &str) -> bool {
    let text = strip_leading_comments(literal);
    upper_shape(text) || lower_shape(text)
}

/// lowercase SQL (`select id from users where id = $1`). A cheap way round an UPPERCASE-only rule, but also the
/// shape of prose ("select a server from the list"), so it needs a structural pair AND a SQL signal (a
/// placeholder, an operator, a parenthesis, a clause keyword, or a one-word select list over a one-word table).
fn lower_shape(text: &str) -> bool {
    let first: String = text
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .collect();
    if first.is_empty() || !first.chars().all(|c| c.is_ascii_lowercase()) {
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
    let words: Vec<&str> = rest
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
        .filter(|w| !w.is_empty())
        .collect();
    let at = |i: usize| words.get(i).copied().unwrap_or("");
    let has = |w: &str| words.contains(&w);
    let structural = match first.as_str() {
        "select" => has("from"),
        "insert" => at(0) == "into",
        "delete" => at(0) == "from",
        "update" => at(1) == "set",
        "create" | "drop" => matches!(
            at(0),
            "table"
                | "index"
                | "unique"
                | "extension"
                | "schema"
                | "view"
                | "type"
                | "function"
                | "trigger"
                | "sequence"
                | "materialized"
        ),
        "alter" => matches!(at(0), "table" | "index" | "type" | "sequence" | "schema"),
        "with" => has("as") && has("select"),
        "truncate" => at(0) == "table",
        _ => false,
    };
    if !structural {
        return false;
    }
    let placeholder = rest
        .as_bytes()
        .windows(2)
        .any(|w| w[0] == b'$' && w[1].is_ascii_digit());
    let symbol = rest.contains(['*', '(', '=', ';', '<', '>']) || rest.contains("::");
    let clause = [
        "where",
        "values",
        "returning",
        "join",
        "group",
        "order",
        "limit",
        "conflict",
    ]
    .iter()
    .any(|k| has(k));
    if placeholder || symbol || clause {
        return true;
    }
    // `select id from users`: one word before FROM, a table-like name after it
    if first == "select"
        && let Some(from) = words.iter().position(|w| *w == "from")
    {
        let table = at(from + 1);
        return from == 1 && !table.is_empty() && !PROSE_WORDS.contains(&table);
    }
    false
}

fn upper_shape(text: &str) -> bool {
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
    if words.is_empty() && first != "SELECT" {
        return SINGLE_WORD.contains(&first.as_str());
    }
    if words
        .iter()
        .any(|w| KEYWORDS.contains(&w.as_str()) || w == "SELECT")
    {
        return true;
    }
    if UTILITY_ONE_NAME.contains(&first.as_str()) {
        // VACUUM metric_samples / LISTEN vezha_events: one object name, qualified or with an underscore
        // (`ANALYZE failed` and `LOCK poisoned` are prose)
        let name = rest.trim().trim_end_matches(';').trim();
        return !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
            && name.contains(['_', '.']);
    }
    if first == "SELECT" {
        // SELECT 1 / SELECT now() / SELECT pg_advisory_lock($1) / SELECT * / SELECT $1 / SELECT CURRENT_DATE + 1
        let body = rest.trim_start();
        let head: String = body
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let after = &body[head.len()..];
        return head.chars().next().is_some_and(|c| c.is_ascii_digit())
            || after.starts_with('(')
            || body.starts_with(['*', '$', '\'', '('])
            || SELECT_VALUE_WORDS.contains(&head.to_ascii_uppercase().as_str())
                && head.chars().all(|c| c.is_ascii_uppercase() || c == '_');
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
    fn closed_gaps() {
        // lowercase
        assert!(is_sql("select id from users where id = $1"));
        assert!(is_sql("insert into t (a) values ($1)"));
        assert!(is_sql("update t set a = 1"));
        assert!(is_sql("delete from t where id = 1"));
        assert!(is_sql("select id from users"));
        assert!(is_sql("create table t (a int)"));
        assert!(is_sql("with x as (select 1) select * from x"));
        // a leading comment
        assert!(is_sql("-- load\nSELECT id FROM users"));
        assert!(is_sql("/* x */ select id from users where a = $1"));
        // a verb and one bare name
        assert!(is_sql("VACUUM metric_samples"));
        assert!(is_sql("ANALYZE public.t;"));
        assert!(is_sql("LISTEN vezha_events"));
        assert!(is_sql("SELECT CURRENT_DATE + 1"));
        assert!(is_sql("SELECT * "));
        assert!(is_sql("SELECT $1"));
    }

    #[test]
    fn closed_gaps_keep_prose_quiet() {
        assert!(!is_sql("select a server from the list"));
        assert!(!is_sql("select one from the list"));
        assert!(!is_sql("delete from the list"));
        assert!(!is_sql("insert into the queue"));
        assert!(!is_sql("update the record set"));
        assert!(!is_sql("Select id from users"));
        assert!(!is_sql("ANALYZE failed"));
        assert!(!is_sql("LOCK poisoned"));
        assert!(!is_sql("LISTEN port"));
        assert!(!is_sql("-- just a comment"));
        assert!(!is_sql("create a server"));
        assert!(!is_sql("with care"));
        assert!(!is_sql("SELECT CURRENTLY"));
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
