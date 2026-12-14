//! "Does this string literal look like SQL?" Heuristic and name-based by design (rulebook 202.10, NAMED
//! RESIDUAL): it finds the obvious sites and none of the laundered ones; section 803 review stays the control.
//!
//! A literal is SQL-shaped when its first word is an UPPERCASE statement verb and it then holds a second SQL
//! keyword (`SELECT x FROM`, `INSERT INTO`, `UPDATE t SET`, ...); a few single-word statements (`BEGIN`,
//! `COMMIT`, `ROLLBACK`, `VACUUM`, ...) count when they are the whole literal; `SELECT 1` / `SELECT now()` count.
//! Lowercase, Title-case and mixed-case SQL (`select id from users where id = $1`, `Select id From users Where id =
//! $1`) counts only with a second SQL signal (a placeholder, an operator, a clause keyword, ...), because the same
//! words are prose ("select a server from the list"); that also keeps `.expect("insert a server")` out.
//! VEZHA-39 A2 QA fix: MERGE, COMMENT ON, CALL, DO $$, REFRESH MATERIALIZED VIEW, SAVEPOINT / RELEASE SAVEPOINT,
//! SHOW, RESET, DISCARD, SET LOCAL / SET SESSION and a utility verb with ONE plain object name (`TRUNCATE sessions`,
//! `ANALYZE users`, `LISTEN events`) are recognised too; prose such as `ANALYZE failed` stays quiet.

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
    "MERGE",
    "REFRESH",
    "RELEASE",
    "COMMENT",
    "SHOW",
    "RESET",
    "DISCARD",
    "CLUSTER",
    "UNLISTEN",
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
    "MATERIALIZED",
];

/// Utility statements that take one object name (`VACUUM metric_samples`, `LISTEN vezha_events`).
const UTILITY_ONE_NAME: &[&str] = &[
    "VACUUM",
    "ANALYZE",
    "REINDEX",
    "TRUNCATE",
    "LISTEN",
    "UNLISTEN",
    "NOTIFY",
    "LOCK",
    "REFRESH",
    "CLUSTER",
    "SAVEPOINT",
];

/// A plain one-word name after a utility verb that is prose and not a table (`ANALYZE failed`, `LOCK poisoned`,
/// `LISTEN port`). A word that ends in `ed` or `ing` is prose as well.
const PROSE_NAMES: &[&str] = &[
    "error", "errors", "ok", "done", "complete", "timeout", "port", "panic", "mutex", "guard",
    "state", "status", "now", "again", "failure", "success", "this", "that", "them", "here",
    "there", "all", "none", "the", "not", "yes", "first", "later", "next", "info", "data", "lock",
    "locks", "a", "an", "i", "it", "is", "as", "at", "by", "in", "of", "on", "or", "so", "to",
    "up", "we", "if",
];

/// Names `SHOW` takes without an underscore.
const SHOW_NAMES: &[&str] = &[
    "timezone",
    "datestyle",
    "intervalstyle",
    "role",
    "search_path",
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
    upper_shape(text) || soft_shape(text)
}

/// `$$` or `$tag$` at the start of a text (a dollar-quoted body: `DO $$ BEGIN ... END $$`).
fn dollar_quote(text: &str) -> bool {
    let Some(rest) = text.strip_prefix('$') else {
        return false;
    };
    let tag: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    rest[tag.len()..].starts_with('$')
}

/// The one object name of `VERB name;` (or `NOTIFY chan, 'payload'`): a single token of letters, digits, `_` and `.`.
fn one_name(rest: &str) -> Option<&str> {
    let name = rest
        .trim()
        .trim_end_matches(';')
        .split(',')
        .next()
        .unwrap_or("")
        .trim();
    (!name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.'))
    .then_some(name)
}

/// A name that is certainly an object name: qualified (`public.t`) or with an underscore (`metric_samples`).
fn qualified_name(rest: &str) -> bool {
    one_name(rest).is_some_and(|n| {
        n.contains(['_', '.'])
            && !n
                .rsplit_once('.')
                .is_some_and(|(_, ext)| FILE_EXTENSIONS.contains(&ext))
    })
}

/// `notify.rs` is a file name, not `schema.table`.
const FILE_EXTENSIONS: &[&str] = &[
    "rs", "toml", "json", "txt", "md", "yaml", "yml", "sql", "log", "conf", "cfg", "sh", "py",
    "js", "ts", "lock", "proto", "env", "csv", "html", "css",
];

/// A plain one-word name (`users`, `sessions`, `t1`) that is not prose.
fn plain_name(rest: &str) -> bool {
    one_name(rest).is_some_and(|n| {
        !n.is_empty()
            && n.chars().next().is_some_and(|c| c.is_ascii_lowercase())
            && n.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            && !n.ends_with("ed")
            && !n.ends_with("ing")
            && !PROSE_NAMES.contains(&n)
    })
}

/// SQL that is not written in UPPERCASE: lowercase (`select id from users where id = $1`), Title-case or mixed case
/// (`Select id From users Where id = $1`). A cheap way round an UPPERCASE-only rule, but also the shape of prose
/// ("select a server from the list"), so it needs a structural pair AND a SQL signal (a placeholder, an operator, a
/// parenthesis, a clause keyword; for all-lowercase text also a one-word select list over a one-word table).
/// A few forms that are never prose (`comment on table`, `refresh materialized view`, `release savepoint`,
/// `set local x = 1`, `do $$`, a utility verb and one qualified name) need no second signal.
fn soft_shape(text: &str) -> bool {
    let first: String = text
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .collect();
    if first.is_empty() || first.chars().all(|c| c.is_ascii_uppercase()) {
        return false;
    }
    let strict = first.chars().any(|c| c.is_ascii_uppercase()); // Title-case / mixed: no one-word-select shortcut
    let verb = first.to_ascii_lowercase();
    let rest = &text[first.len()..];
    if rest
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return false;
    }
    let lowered: Vec<String> = rest
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
        .filter(|w| !w.is_empty())
        .map(|w| w.to_ascii_lowercase())
        .collect();
    let words: Vec<&str> = lowered.iter().map(String::as_str).collect();
    let at = |i: usize| words.get(i).copied().unwrap_or("");
    let has = |w: &str| words.contains(&w);
    // 0 no structure, 1 structure (a second signal is needed), 2 definite
    let structural: u8 = match verb.as_str() {
        "select" => u8::from(has("from")),
        "insert" => u8::from(at(0) == "into"),
        "delete" => u8::from(at(0) == "from"),
        "update" => u8::from(at(1) == "set"),
        "create" | "drop" => u8::from(matches!(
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
        )),
        "alter" => u8::from(matches!(
            at(0),
            "table" | "index" | "type" | "sequence" | "schema"
        )),
        "with" => u8::from(has("as") && has("select")),
        "truncate" if at(0) == "table" => 1,
        "merge" => {
            if at(0) == "into" && has("using") && (has("on") || has("when")) {
                2
            } else {
                0
            }
        }
        "comment" => {
            if at(0) == "on"
                && matches!(
                    at(1),
                    "table"
                        | "column"
                        | "index"
                        | "schema"
                        | "function"
                        | "view"
                        | "type"
                        | "sequence"
                        | "extension"
                        | "constraint"
                        | "role"
                        | "database"
                )
            {
                2
            } else {
                0
            }
        }
        "refresh" if at(0) == "materialized" && at(1) == "view" => 2,
        "release" if at(0) == "savepoint" => 2,
        "set" if matches!(at(0), "local" | "session") => {
            if rest.contains('=')
                || rest.to_ascii_lowercase().contains(" to '")
                || has("authorization")
            {
                2
            } else {
                0
            }
        }
        "do" if dollar_quote(rest.trim_start()) => 2,
        _ => 0,
    };
    // only the verbs that are not everyday English: `lock x_y`, `notify a_b` or `listen to_x` are prose in an
    // `.expect(..)` message (a file of the real tree has `.expect("lock app_users")`)
    let utility = matches!(verb.as_str(), "vacuum" | "reindex" | "truncate");
    if structural == 2 || utility && qualified_name(rest) {
        return true;
    }
    if structural == 0 {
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
    if verb == "select"
        && !strict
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
    // forms that carry no SQL keyword of their own
    let single = words.len() == 1;
    let token = rest.trim().trim_end_matches(';').trim();
    match first.as_str() {
        "COMMENT" if words.first().is_some_and(|w| w == "ON") => return true,
        "CALL" => {
            // CALL refresh_stats($1)
            let name: String = rest
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
                .collect();
            if !name.is_empty() && rest.trim_start()[name.len()..].starts_with('(') {
                return true;
            }
        }
        "DO" if dollar_quote(rest.trim_start()) => return true,
        "SHOW" | "RESET" if single => {
            // SHOW ALL / SHOW server_version / SHOW TimeZone / RESET ROLE: one word that is a configuration name
            let lower = token.to_ascii_lowercase();
            if token == "ALL"
                || qualified_name(token)
                || SHOW_NAMES.contains(&lower.as_str())
                || (first == "RESET" && token == "ROLE")
            {
                return true;
            }
        }
        "DISCARD" if single => {
            if matches!(token, "ALL" | "PLANS" | "SEQUENCES" | "TEMP" | "TEMPORARY") {
                return true;
            }
        }
        _ => {}
    }
    if UTILITY_ONE_NAME.contains(&first.as_str()) {
        // VACUUM metric_samples / LISTEN vezha_events / TRUNCATE sessions / SAVEPOINT s1: one object name, qualified, with
        // an underscore or a plain lowercase word (`ANALYZE failed`, `LOCK poisoned` and `LISTEN port` are prose)
        return qualified_name(rest)
            || plain_name(rest)
            || first == "SAVEPOINT" && one_name(rest).is_some();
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

    /// VEZHA-39 A2 QA fix (finding 4): statements the first heuristic missed.
    #[test]
    fn qa_fix_title_case_and_other_verbs() {
        // Title-case and mixed case, with a second SQL signal
        assert!(is_sql("Select id From users Where id = $1"));
        assert!(is_sql("Insert Into users (a) Values ($1)"));
        assert!(is_sql("Update users Set a = 1"));
        assert!(is_sql("Delete From users Where id = $1"));
        assert!(is_sql("sElEcT id fRoM users wHeRe id = $1"));
        assert!(is_sql("Create Table t (a int)"));
        // MERGE, COMMENT, REFRESH, RELEASE, SET LOCAL, DO in every case
        assert!(is_sql(
            "MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE"
        ));
        assert!(is_sql(
            "merge into t using s on t.id = s.id when matched then delete"
        ));
        assert!(is_sql(
            "Merge Into t Using s On t.id = s.id When Matched Then Delete"
        ));
        assert!(is_sql("COMMENT ON TABLE t IS 'x'"));
        assert!(is_sql("comment on column t.a is 'x'"));
        assert!(is_sql("REFRESH MATERIALIZED VIEW mv"));
        assert!(is_sql("refresh materialized view mv"));
        assert!(is_sql("SAVEPOINT s1"));
        assert!(is_sql("RELEASE SAVEPOINT s1"));
        assert!(is_sql("release savepoint s1"));
        assert!(is_sql("SET LOCAL statement_timeout = '5s'"));
        assert!(is_sql("set local statement_timeout = '5s'"));
        assert!(is_sql("Set Session statement_timeout To '5s'"));
        assert!(is_sql("DO $$ BEGIN PERFORM 1; END $$"));
        assert!(is_sql("do $body$ begin perform 1; end $body$"));
        assert!(is_sql("CALL refresh_stats($1)"));
        // utility verbs with one plain object name
        assert!(is_sql("TRUNCATE sessions"));
        assert!(is_sql("ANALYZE users"));
        assert!(is_sql("VACUUM users"));
        assert!(is_sql("REINDEX users;"));
        assert!(is_sql("CLUSTER users"));
        assert!(is_sql("LISTEN events"));
        assert!(is_sql("UNLISTEN events"));
        assert!(is_sql("NOTIFY events, 'x'"));
        assert!(is_sql("truncate metric_samples"));
        assert!(is_sql("vacuum public.t"));
        assert!(is_sql("REFRESH mv_daily"));
        // SHOW, RESET, DISCARD
        assert!(is_sql("SHOW ALL"));
        assert!(is_sql("SHOW server_version"));
        assert!(is_sql("SHOW TimeZone"));
        assert!(is_sql("RESET ALL"));
        assert!(is_sql("RESET statement_timeout"));
        assert!(is_sql("RESET ROLE"));
        assert!(is_sql("DISCARD ALL"));
        assert!(is_sql("DISCARD PLANS"));
        assert!(is_sql("DISCARD TEMP"));
    }

    #[test]
    fn qa_fix_prose_stays_quiet() {
        assert!(!is_sql("Select a server from the list"));
        assert!(!is_sql("Select id from users"));
        assert!(!is_sql("Merge into main"));
        assert!(!is_sql("Merge into main using squash"));
        assert!(!is_sql("Comment on this change"));
        assert!(!is_sql("Set session timeout to 30 minutes"));
        assert!(!is_sql("Do this now"));
        assert!(!is_sql("Call me"));
        assert!(!is_sql("CALL failed"));
        assert!(!is_sql("CALL ME"));
        assert!(!is_sql("DO IT"));
        assert!(!is_sql("ANALYZE failed"));
        assert!(!is_sql("ANALYZING users"));
        assert!(!is_sql("ANALYZE timeout"));
        assert!(!is_sql("ANALYZE done"));
        assert!(!is_sql("LISTEN port"));
        assert!(!is_sql("LISTEN failed"));
        assert!(!is_sql("LOCK poisoned"));
        assert!(!is_sql("TRUNCATE the output"));
        assert!(!is_sql("truncate output"));
        assert!(!is_sql("analyze users"));
        assert!(!is_sql("listen events"));
        assert!(!is_sql("Show details"));
        assert!(!is_sql("SHOW DETAILS"));
        assert!(!is_sql("SHOW details now"));
        assert!(!is_sql("RESET FAILED"));
        assert!(!is_sql("RESET the counter"));
        assert!(!is_sql("DISCARD changes"));
        assert!(!is_sql("RELEASE notes"));
        assert!(!is_sql("RELEASE 1.2"));
        assert!(!is_sql("REFRESH failed"));
        assert!(!is_sql("COMMENT here"));
        assert!(!is_sql("SAVEPOINT"));
        // found on the real tree by the measurement: an `.expect(..)` message and a file name
        assert!(!is_sql("lock app_users"));
        assert!(!is_sql("notify.rs"));
        assert!(!is_sql("NOTIFY.rs"));
        assert!(!is_sql("listen to_x"));
    }
}
