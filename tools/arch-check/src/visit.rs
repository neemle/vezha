//! The per-file scan: one syn pass that finds SQL literals and call sites, bypass names, infrastructure
//! literals, forbidden / banned crate paths and layer edges, each tagged production or test.

use crate::alias::Aliases;
use crate::sqlshape::is_sql;
use crate::tree::is_test_attrs;
use crate::{Finding, rules};
use proc_macro2::{Delimiter, TokenStream, TokenTree};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::str::FromStr;
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{
    BinOp, Expr, ExprBinary, ExprCall, ExprMethodCall, ExprPath, ItemMod, ItemUse, LitStr, Macro,
    Meta, Path, Token, UseTree,
};

/// An identifier as its name: a raw identifier (`r#sql_query`) is the same name (S-RAW-0b, QA finding 7).
pub fn idstr(ident: &syn::Ident) -> String {
    let text = ident.to_string();
    match text.strip_prefix("r#") {
        Some(rest) => rest.to_string(),
        None => text,
    }
}

/// What the walker knows about the crate that holds the file.
pub struct CrateInfo {
    pub name_norm: String,
    pub root_layer: Option<String>,
    pub top_names: BTreeSet<String>,
    /// Layer of each top-level module (None: test or unmapped).
    pub top_layer: BTreeMap<String, Option<String>>,
    /// Every mapped file of the crate is in the layer of the crate itself: for `same_layer = "deny"` the crate is ONE module.
    pub uniform: bool,
}

/// (description, layer, identity) of what a path points at.
type Target = (String, Option<String>, String);

pub struct World {
    pub edges: BTreeSet<(String, String)>,
    /// Layers with `same_layer = "deny"`.
    pub deny_same: BTreeSet<String>,
    /// Layer of each configured crate, keyed by its normalised (`-` -> `_`) name.
    pub crate_layers: BTreeMap<String, String>,
}

pub struct FileCtx<'a> {
    pub rel: &'a str,
    pub layer: Option<&'a str>,
    pub file_is_test: bool,
    pub in_adapter_sql: bool,
    pub sql_allowed: bool,
    pub infra_ok: bool,
    pub forbidden: &'a HashSet<String>,
    pub banned: &'a HashSet<String>,
    pub modpath: Vec<String>,
    pub is_root: bool,
    /// Directory of the crate (relative to the root, `/` separated): what `env!("CARGO_MANIFEST_DIR")` stands for.
    pub crate_dir: &'a str,
    /// `settings.sql_migration_globs`: where an `include_str!` of a SQL file is allowed to point.
    pub migration_globs: &'a [String],
    /// S-RAW-0b: the names the workspace's `use` items give to watched paths (`use diesel::dsl as d;`).
    pub aliases: &'a Aliases,
    /// The file mentions diesel / diesel-async: its free-form macro bodies are read lexically, fail closed.
    pub diesel_file: bool,
    /// S-RAW-0e: the text of the file (the `cfg(..)` ranges that no configuration of the compiler guard compiles are read from it).
    pub source: &'a str,
    /// The file is one of `settings.sql_binding_globs`: `define_sql_function!` and the operator macros may be declared here.
    pub binding_ok: bool,
    /// S-RAW-0d: the file is one of `settings.sql_library_files`: it may hold typed declarations ONLY (see [`LIBRARY_MACROS`]).
    pub library: bool,
    /// `settings.sql_operator_tokens`: the only operators an `infix_operator!` family macro may splice into SQL.
    pub operator_tokens: &'a [String],
    /// The file is one of `settings.process_spawn_globs`.
    pub process_ok: bool,
    /// The file is one of `settings.ffi_extern_globs`.
    pub ffi_ok: bool,
    /// `settings.sql_dangerous_functions`: SQL function names no typed binding may declare (exact, or a prefix ending in `*`).
    pub dangerous: &'a [String],
    /// S-RAW-0f: `[[inert_connection_impl]]`, the one `impl SimpleConnection` that does nothing, pinned by file, type and tokens.
    pub inert: &'a [crate::config::InertConnectionImpl],
}

/// Every token of an item, flattened to words one space apart: identifiers, punctuation characters, literals and the delimiters of
/// the groups (comments and layout are not tokens). The text `[[inert_connection_impl]]` pins (S-RAW-0f).
pub fn item_tokens(tokens: TokenStream) -> String {
    fn walk(tokens: TokenStream, out: &mut Vec<String>) {
        for token in tokens {
            match token {
                TokenTree::Ident(i) => out.push(i.to_string()),
                TokenTree::Punct(p) => out.push(p.as_char().to_string()),
                TokenTree::Literal(l) => out.push(l.to_string()),
                TokenTree::Group(g) => {
                    let (open, close) = match g.delimiter() {
                        Delimiter::Parenthesis => ("(", ")"),
                        Delimiter::Brace => ("{", "}"),
                        Delimiter::Bracket => ("[", "]"),
                        Delimiter::None => ("", ""),
                    };
                    if !open.is_empty() {
                        out.push(open.to_string());
                    }
                    walk(g.stream(), out);
                    if !close.is_empty() {
                        out.push(close.to_string());
                    }
                }
            }
        }
    }
    let mut words = Vec::new();
    walk(tokens, &mut words);
    words.join(" ")
}

/// The source text between two positions of the file (`proc_macro2` locations: 1-based line, 0-based column in characters).
fn source_between(
    source: &str,
    start: proc_macro2::LineColumn,
    end: proc_macro2::LineColumn,
) -> Option<String> {
    let lines: Vec<&str> = source.split('\n').collect();
    let line = |n: usize| lines.get(n.checked_sub(1)?).copied();
    let cut = |text: &str, from: usize, to: Option<usize>| -> String {
        let chars: Vec<char> = text.chars().collect();
        let to = to.unwrap_or(chars.len()).min(chars.len());
        chars[from.min(to)..to].iter().collect()
    };
    if start.line == end.line {
        return Some(cut(line(start.line)?, start.column, Some(end.column)));
    }
    let mut out = cut(line(start.line)?, start.column, None);
    for n in start.line + 1..end.line {
        out.push('\n');
        out.push_str(line(n)?);
    }
    out.push('\n');
    out.push_str(&cut(line(end.line)?, 0, Some(end.column)));
    Some(out)
}

pub fn norm(name: &str) -> String {
    name.replace('-', "_")
}

/// Method names that hand a string to the database, with the least number of arguments that makes the call
/// a database call (reqwest's `.query(&[..])` has one). `execute`, `query_one` and `query_all` count with ONE
/// argument too (sea-orm: `db.execute(stmt)`): a one-argument `.execute(request)` of an HTTP client is a false
/// positive that an `[[ignore]]` entry can waive (there is none in the repository today).
fn call_min_args(name: &str) -> Option<usize> {
    Some(match name {
        "query" | "query_opt" | "query_raw" | "query_typed" | "query_typed_raw" | "execute_raw"
        | "prepare_typed" | "prepare_typed_cached"
        // S-RAW-0b (QA finding 5c): the verbs of the other drivers (rusqlite `query_row` / `query_map`, mysql
        // `exec_drop` / `exec_batch` / `exec_first` / `exec_iter`, odbc `exec_direct`): none of those crates may be a
        // dependency (rule `db-dependency-not-allowed`), the names are the second line of defence
        | "query_row" | "query_map" | "exec_drop" | "exec_batch" | "exec_first" | "exec_iter"
        | "exec_direct"
        // S-RAW-0c: the verbs of tokio-postgres 0.7.18 that the list did not name (read from the pinned source by the inventory of
        // check-sql-lint.sh): the scalar and typed variants
        | "execute_typed" | "query_scalar" | "query_one_scalar" | "query_opt_scalar" | "query_typed_one"
        | "query_typed_opt"
        // S-RAW-0e (QA finding 1): `Transaction::bind(&text, &[])` / `bind_raw` prepare AND bind a statement from text (the compiler
        // guard lists them; the scan had no entry). Two arguments: diesel's `.bind::<T, _>(value)` has one.
        | "bind" | "bind_raw" => 2,
        "execute"
        | "query_one"
        | "query_all"
        | "execute_unprepared"
        | "batch_execute"
        | "simple_query"
        | "prepare"
        | "prepare_cached"
        | "copy_in"
        | "copy_out"
        // S-RAW-0c: `simple_query_raw(sql)`, `Transaction::savepoint(name)` (splices `SAVEPOINT {name}`: two production calls the
        // scan never counted), `AnsiTransactionManager::begin_transaction_sql(conn, sql)` (one argument besides the receiver)
        | "simple_query_raw"
        | "savepoint"
        | "execute_batch"
        | "query_drop"
        | "query_iter" => 1,
        _ => return None,
    })
}

/// Is `name(args)` a database call? `arity` counts the arguments of the METHOD form (the receiver of a path-form
/// call is not counted); `words` are the lowercased identifiers of the arguments. A one-argument `execute(x)` is also
/// what an HTTP client or a task executor has (`client.execute(request)`), so it counts only when an identifier of
/// the argument says "statement" (`stmt`, `statement`, `sql`, `query`): sea-orm's `db.execute(stmt)`.
fn call_matches(name: &str, arity: usize, words: &dyn Fn() -> String) -> bool {
    let Some(min) = call_min_args(name) else {
        return false;
    };
    if arity < min {
        return false;
    }
    if name == "execute" && arity == 1 {
        let words = words();
        return ["stmt", "statement", "sql", "query"]
            .iter()
            .any(|w| words.contains(w));
    }
    true
}

/// The lowercased identifiers of an expression, space separated (paths, method names, fields, calls, references).
fn expr_words(e: &Expr, out: &mut String) {
    fn word(out: &mut String, s: String) {
        out.push_str(&s.to_ascii_lowercase());
        out.push(' ');
    }
    match e {
        Expr::Path(p) => {
            for s in &p.path.segments {
                word(out, s.ident.to_string());
            }
        }
        Expr::MethodCall(m) => {
            word(out, m.method.to_string());
            expr_words(&m.receiver, out);
            m.args.iter().for_each(|a| expr_words(a, out));
        }
        Expr::Call(c) => {
            expr_words(&c.func, out);
            c.args.iter().for_each(|a| expr_words(a, out));
        }
        Expr::Reference(r) => expr_words(&r.expr, out),
        Expr::Field(f) => expr_words(&f.base, out),
        Expr::Paren(p) => expr_words(&p.expr, out),
        Expr::Try(t) => expr_words(&t.expr, out),
        Expr::Await(a) => expr_words(&a.base, out),
        _ => {}
    }
}

/// The lowercased identifiers of a token group, space separated.
fn token_words(tokens: TokenStream, out: &mut String) {
    for token in tokens {
        match token {
            TokenTree::Ident(i) => {
                out.push_str(&i.to_string().to_ascii_lowercase());
                out.push(' ');
            }
            TokenTree::Group(g) => token_words(g.stream(), out),
            _ => {}
        }
    }
}

/// Type and trait names that exist only to hand a raw string to diesel / diesel-async (S-RAW-0, `diesel-raw-escape`):
/// `SqlLiteral` (the type of `sql::<T>(..)`), `SqlQuery` / `BoxedSqlQuery` (of `sql_query(..)`), `UncheckedBind`, and the
/// `batch_execute` traits `SimpleConnection` / `SimpleAsyncConnection` (importing one is what makes `conn.batch_execute(sql)`
/// compile).
const ESCAPE_TYPES: &[&str] = &[
    "SqlLiteral",
    "SqlQuery",
    "BoxedSqlQuery",
    // S-RAW-0e (QA finding 1): in ci/sql-lint/clippy.toml, absent from this list
    "BoxedCloneSqlQuery",
    "CollectedQuery",
    "UncheckedBind",
    "SimpleConnection",
    "SimpleAsyncConnection",
];

/// Names of the diesel migration facility that may appear only in the Postgres adapter (S-RAW-0).
const MIGRATION_TYPES: &[&str] = &[
    "MigrationHarness",
    "AsyncMigrationHarness",
    "EmbeddedMigrations",
    "FileBasedMigrations",
    "HarnessWithOutput",
];

/// The methods of diesel's `AstPass` / `QueryBuilder` that put text into the statement: as a path (`AstPass::push_sql(&mut p, ..)`,
/// `<AstPass<Pg>>::push_sql(..)`, `<B as QueryBuilder<Pg>>::push_identifier`) or as a function value, the `.push_sql(..)` method
/// rule does not see them (S-RAW-0b, QA finding 2).
/// S-RAW-0c: `AnsiTransactionManager::begin_transaction_sql(conn, sql)` (diesel 2.4.0 and diesel-async 0.10.0, public: "begin a transaction
/// with custom SQL") hands the string to the server as it is, so it is an escape hatch of diesel too (QA finding 3 of S-RAW-0b).
const AST_PASS_METHODS: &[&str] = &["push_sql", "push_identifier", "begin_transaction_sql"];

/// The `define_sql_function!` family and the operator macros: each splices a STRING of its declaration into the statement
/// (`#[sql_name = ".."]`, `infix_operator!(Name, " op ")`). A typed binding is not raw SQL only while that string is a plain
/// function name or one of a closed list of operators (S-RAW-0b, QA finding 3).
const BINDING_MACROS: &[&str] = &[
    "define_sql_function",
    "sql_function",
    "infix_operator",
    "postfix_operator",
    "prefix_operator",
];
const OPERATOR_MACROS: &[&str] = &["infix_operator", "postfix_operator", "prefix_operator"];
/// S-RAW-0e: the HIDDEN macros of diesel 2.4 that carry operator or function text (the `__diesel_*` family is matched by prefix as well).
const HIDDEN_DIESEL_MACROS: &[&str] = &[
    "diesel_infix_operator",
    "diesel_postfix_operator",
    "diesel_prefix_operator",
    "no_arg_sql_function_body",
    "no_arg_sql_function_body_except_to_sql",
];

/// S-RAW-0d: the macros a file of `settings.sql_library_files` may invoke: the typed-binding macros (their text is validated by
/// [`Visitor::binding_macro`]) and diesel's declarations of tables. Any other macro (`format!`, `concat!`, `include_str!`, a
/// `macro_rules!` of the file's own, ..) can make or carry text, and is a finding there.
const LIBRARY_MACROS: &[&str] = &[
    "define_sql_function",
    "infix_operator",
    "postfix_operator",
    "prefix_operator",
    "table",
    "allow_tables_to_appear_in_same_query",
    "joinable",
];

/// A `#[sql_name = ".."]` value: a (schema-qualified) lower-case identifier, `^[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*)?$`.
pub fn valid_sql_name(name: &str) -> bool {
    let part = |p: &str| {
        let mut chars = p.chars();
        chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
            && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    };
    let mut parts = name.split('.');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(a), None, _) => part(a),
        (Some(a), Some(b), None) => part(a) && part(b),
        _ => false,
    }
}

/// The text of an operator macro: one of the configured tokens, with at most one space on each side.
pub fn valid_operator(text: &str, tokens: &[String]) -> bool {
    let inner = text.strip_prefix(' ').unwrap_or(text);
    let inner = inner.strip_suffix(' ').unwrap_or(inner);
    tokens.iter().any(|t| t == inner)
}

/// File names of the shared libraries of database client libraries (a string handed to `dlopen` / `libloading`).
const DB_LIBRARIES: &[&str] = &[
    "libpq",
    "libsqlite3",
    "libmysqlclient",
    "libmariadb",
    "libodbc",
    "libclntsh",
    "libcassandra",
];

/// Names of the command line clients of databases: a process that runs one is a database access that no SQL rule reads.
const DB_TOOLS: &[&str] = &[
    "psql",
    "pg_dump",
    "pg_dumpall",
    "pg_restore",
    "pg_basebackup",
    "createdb",
    "dropdb",
    "createuser",
    "dropuser",
    "pgcli",
    "usql",
    "sqlite3",
    "litecli",
    "mysql",
    "mysqldump",
    "mysqlsh",
    "mariadb",
    "mycli",
    "sqlcmd",
    "isql",
    "clickhouse-client",
    "clickhouse",
    "cockroach",
    "duckdb",
    "cqlsh",
    "sqlplus",
];

/// Prefixes of the functions of the C client libraries of databases (libpq, sqlite3, the MySQL client, ODBC, OCI).
const DB_FFI_PREFIXES: &[&str] = &[
    "PQ",
    "sqlite3_",
    "mysql_",
    "mariadb_",
    "SQLExec",
    "SQLPrepare",
    "SQLConnect",
    "OCI",
];

/// Library names of a `#[link(name = "..")]` of a database client library.
const DB_LINK_NAMES: &[&str] = &[
    "pq",
    "sqlite3",
    "mysqlclient",
    "mariadb",
    "odbc",
    "clntsh",
    "cassandra",
];

/// The program name of a `Command::new("..")` literal: the last path component without `.exe`.
fn program_name(literal: &str) -> String {
    let base = literal.rsplit(['/', '\\']).next().unwrap_or(literal);
    let lower = base.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

/// Is this path (an expression, a type or one leaf of a `use`) a raw-string escape hatch of the ORM? Returns its text.
/// The forms: `diesel::sql_query`, `diesel::dsl::sql` / `dsl::sql` / `sql_literal::sql` (also as a `use` leaf, which is
/// what makes the bare `sql_query(..)` / `sql::<T>(..)` calls of the file possible), the type names of [`ESCAPE_TYPES`],
/// and the sea-orm / sea-query raw constructors of the older `orm-escape-hatch` rule (which stops at the adapter's border).
fn escape_path(segs: &[String]) -> Option<String> {
    let n = segs.len();
    let last = segs.last()?.as_str();
    let hit = segs.iter().any(|s| ESCAPE_TYPES.contains(&s.as_str()))
        || (n >= 2 && AST_PASS_METHODS.contains(&last))
        || (n >= 2 && last == "sql_query")
        || (n >= 2
            && last == "sql"
            && matches!(segs[n - 2].as_str(), "dsl" | "sql_literal" | "diesel"))
        || (norm(&segs[0]) == "sea_query" && n >= 2)
        // the struct literal `sea_orm::Statement { sql: .., .. }` is `Statement::from_string` without the call (S-RAW-0b)
        || (norm(&segs[0]) == "sea_orm" && n >= 2 && last == "Statement")
        || (n >= 2
            && matches!(
                (segs[n - 2].as_str(), last),
                ("Statement", "from_string" | "from_sql_and_values")
                    | (
                        "Expr" | "Func",
                        "cust" | "cust_with_values" | "cust_with_expr"
                    )
            ));
    hit.then(|| segs.join("::"))
}

/// Is this path the migration facility of diesel (S-RAW-0, `embed-migrations-outside-adapter`)?
fn migration_path(segs: &[String], is_use: bool) -> Option<String> {
    let first = norm(segs.first()?);
    let hit = (first == "diesel_migrations" && (segs.len() >= 2 || is_use))
        || (first == "diesel" && segs.get(1).is_some_and(|s| s == "migration"))
        || segs.iter().any(|s| MIGRATION_TYPES.contains(&s.as_str()));
    hit.then(|| segs.join("::"))
}

/// Does a token stream mention this identifier (nested groups included)?
fn tokens_have_ident(tokens: &TokenStream, name: &str) -> bool {
    tokens.clone().into_iter().any(|t| match t {
        TokenTree::Ident(i) => i == name,
        TokenTree::Group(g) => tokens_have_ident(&g.stream(), name),
        _ => false,
    })
}

const HANDLE_NAMES: &[&str] = &[
    "PgPool",
    "PgConn",
    "DatabaseConnection",
    "DatabaseTransaction",
];
const FORMAT_MACROS: &[&str] = &["format", "format_args", "write", "writeln", "concat"];
/// Types whose method paths, used as function VALUES, are database calls (`tokio_postgres::Client::batch_execute`).
const DRIVER_TYPES: &[&str] = &[
    "Client",
    "Transaction",
    "GenericClient",
    "GenericConnection",
    "Connection",
    "AsyncPgConnection",
    "PgConnection",
    "SimpleConnection",
    "SimpleAsyncConnection",
    "DatabaseConnection",
    "DatabaseTransaction",
    "ConnectionTrait",
];

pub struct Visitor<'a> {
    pub cx: &'a FileCtx<'a>,
    pub ci: &'a CrateInfo,
    pub world: &'a World,
    pub out: Vec<Finding>,
    test_depth: usize,
    inline: Vec<String>,
    macros: Vec<String>,
    add_depth: usize,
    /// Inside a `concat!` whose joined text was judged as one SQL statement: its fragments are not judged again.
    concat_sql: usize,
    /// Inside the arguments of `include_str!` / `include_bytes!` / `include!` (judged by the include rules, not as a literal).
    include_depth: usize,
    /// The address of the `ExprPath` that is the callee of the call being visited (a callee is judged as a call, not as a value).
    callee: usize,
    /// S-RAW-0e: the line ranges under a `cfg(..)` that no configuration of the compiler guard satisfies.
    uncovered: Vec<(usize, usize)>,
    /// S-RAW-0f: the indexes of the `[[inert_connection_impl]]` entries this file's impls matched (one per match).
    pub inert_used: Vec<usize>,
    /// The flattened tokens of the impls that stand where an entry says but are not the pinned ones (for the message of a stale entry).
    pub inert_seen: Vec<String>,
}

impl<'a> Visitor<'a> {
    pub fn new(cx: &'a FileCtx<'a>, ci: &'a CrateInfo, world: &'a World) -> Self {
        Visitor {
            cx,
            ci,
            world,
            out: Vec::new(),
            uncovered: crate::cfgrange::uncovered_ranges(cx.source),
            test_depth: 0,
            inline: Vec::new(),
            macros: Vec::new(),
            add_depth: 0,
            concat_sql: 0,
            include_depth: 0,
            callee: 0,
            inert_used: Vec::new(),
            inert_seen: Vec::new(),
        }
    }

    /// S-RAW-0f: the index of the `[[inert_connection_impl]]` entry that pins THIS `impl SimpleConnection` (file, `Self` type, tokens).
    fn inert_entry(&mut self, node: &syn::ItemImpl) -> Option<usize> {
        let syn::Type::Path(self_ty) = &*node.self_ty else {
            return None;
        };
        let name = idstr(&self_ty.path.segments.last()?.ident);
        let candidates: Vec<usize> = self
            .cx
            .inert
            .iter()
            .enumerate()
            .filter(|(_, e)| e.file == self.cx.rel && e.type_name == name)
            .map(|(i, _)| i)
            .collect();
        if candidates.is_empty() {
            return None;
        }
        let text = source_between(
            self.cx.source,
            node.impl_token.span.start(),
            node.brace_token.span.close().end(),
        )?;
        let tokens = TokenStream::from_str(&text).ok()?;
        let flat = item_tokens(tokens);
        let found = candidates
            .into_iter()
            .find(|i| self.cx.inert[*i].tokens == flat);
        if found.is_none() {
            // the impl is where an entry says it is, but it is not the pinned one: say what it is (the owner updates the pin knowingly)
            self.inert_seen.push(flat);
        }
        found
    }

    fn in_test(&self) -> bool {
        self.cx.file_is_test || self.test_depth > 0
    }

    /// S-RAW-0d: is the visitor inside the arguments of a typed-declaration macro (`define_sql_function! { .. }`, `table! { .. }`)?
    fn in_library_macro(&self) -> bool {
        self.macros
            .iter()
            .any(|m| LIBRARY_MACROS.contains(&m.as_str()))
    }

    fn push(&mut self, rule: &'static str, line: usize, message: String) {
        // S-RAW-0e: a raw-SQL finding of production code under a cfg that the compiler guard never compiles gets a twin
        let twin = matches!(
            rule,
            rules::RAW_SQL_CALL
                | rules::RAW_SQL_LITERAL
                | rules::RAW_SQL_IN_ADAPTER
                | rules::SQL_INTERPOLATED
                | rules::DIESEL_RAW_ESCAPE
                | rules::UNKNOWN_DB_SINK
        ) && !self.in_test()
            && self.uncovered.iter().any(|&(a, b)| a <= line && line <= b);
        self.out.push(Finding {
            rule,
            file: self.cx.rel.to_string(),
            line,
            message,
        });
        if twin {
            self.out.push(Finding {
                rule: rules::CFG_UNCOMPILED,
                file: self.cx.rel.to_string(),
                line,
                message: format!(
                    "a `{rule}` finding under a cfg(..) predicate that no configuration of scripts/ci/check-sql-lint.sh (dev and release, glibc x86_64 and the two musl targets, default features) compiles: clippy never read this code"
                ),
            });
        }
    }

    fn sql_rule(&self, call: bool) -> Option<&'static str> {
        if self.cx.sql_allowed {
            return None;
        }
        Some(if self.in_test() {
            if call {
                rules::RAW_SQL_CALL_TEST
            } else {
                rules::RAW_SQL_LITERAL_TEST
            }
        } else if self.cx.in_adapter_sql {
            rules::RAW_SQL_IN_ADAPTER
        } else if call {
            rules::RAW_SQL_CALL
        } else {
            rules::RAW_SQL_LITERAL
        })
    }

    /// One SQL statement found (a literal, a joined `concat!`): the literal finding, and the interpolation one.
    fn sql_text(&mut self, shown: &str, full: &str, line: usize, interpolated: bool) {
        if let Some(rule) = self.sql_rule(false) {
            self.push(rule, line, format!("SQL literal: {shown}"));
            // S-RAW-0e (QA finding 5): the CONTENT of a counted statement is fingerprinted (the pin counts findings, and a pinned
            // statement swapped for another of the same shape, SELECT -> DELETE, left every count as it was)
            if matches!(rule, rules::RAW_SQL_LITERAL | rules::RAW_SQL_IN_ADAPTER) {
                let normalised = full.split_whitespace().collect::<Vec<_>>().join(" ");
                crate::record_sql_text(self.cx.rel, normalised);
            }
        }
        if interpolated && !self.in_test() && !self.cx.sql_allowed {
            self.push(
                rules::SQL_INTERPOLATED,
                line,
                format!("SQL text built by format!/concat/+: {shown}"),
            );
        }
    }

    fn literal(&mut self, value: &str, line: usize) {
        let shown: String = value
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(60)
            .collect();
        // S-RAW-0d: a typed-library file holds declarations only; the text of a declaration (a `sql_name`, an operator) lives inside a
        // typed-declaration macro and is judged there, so a literal anywhere else is text that could be SQL
        if self.cx.library && !self.in_library_macro() {
            self.escape(
                &format!("a string literal in a typed-library file (settings.sql_library_files holds declarations only): {shown}"),
                line,
            );
        }
        if self.concat_sql == 0 && is_sql(value) {
            let formatted = self
                .macros
                .last()
                .is_some_and(|m| FORMAT_MACROS.contains(&m.as_str()))
                || self.add_depth > 0;
            self.sql_text(&shown, value, line, formatted);
        }
        // S-RAW-0b: the name of a shared library of a database client handed to the loader (`libpq.so.5`)
        let lower = value.to_ascii_lowercase();
        if value.len() <= 200
            && !value.contains(char::is_whitespace)
            && DB_LIBRARIES.iter().any(|l| lower.starts_with(l))
        {
            self.sink(&format!("database client library named: {shown}"), line);
        }
        // S-RAW-0b (QA finding 8): a SQL file named by a literal path in production code is a SQL file read at run time
        // (`std::fs::read_to_string("migrations/seed.sql")`); the compile-time includes are judged where they are made
        if self.include_depth == 0
            && !self.in_test()
            && value.len() <= 300
            && !value.contains(char::is_whitespace)
            && crate::sqlfiles::ends_with_sql_ext(value)
        {
            self.push(
                rules::SQL_FILE_OUTSIDE_MIGRATIONS,
                line,
                format!("SQL file named by a path literal in production code: {shown}"),
            );
        }
        if self.in_test() || self.cx.infra_ok {
            return;
        }
        // `vezha.v1` is the gRPC / protobuf package name, not a subject.
        let proto_package = value
            .strip_prefix("vezha.v")
            .is_some_and(|rest| rest.chars().next().is_some_and(|c| c.is_ascii_digit()));
        if value.starts_with("vezha.") && !proto_package && is_subject_shape(value) {
            self.push(
                rules::INFRA_NATS,
                line,
                format!("NATS subject literal: {shown}"),
            );
        } else if value.starts_with("vezha:") {
            self.push(
                rules::INFRA_REDIS,
                line,
                format!("Redis key literal: {shown}"),
            );
        } else if value.starts_with("http://") || value.starts_with("https://") {
            self.push(rules::INFRA_URL, line, format!("HTTP URL literal: {shown}"));
        }
    }

    fn call(&mut self, name: &str, line: usize) {
        if let Some(rule) = self.sql_rule(true) {
            self.push(rule, line, format!("database call site .{name}(..)"));
        }
    }

    /// S-RAW-0: one raw-string escape hatch of diesel / diesel-async. EVERY crate, the Postgres adapter included (the
    /// older rules stop at the adapter's border); `[[allow_sql]]` does not apply (nothing allows an escape hatch: a
    /// time-boxed `[[ignore]]` is the only waiver). Test code is the informational twin.
    fn escape(&mut self, what: &str, line: usize) {
        let rule = if self.in_test() {
            rules::DIESEL_RAW_ESCAPE_TEST
        } else {
            rules::DIESEL_RAW_ESCAPE
        };
        self.push(rule, line, format!("raw SQL escape hatch: {what}"));
    }

    /// S-RAW-0b: a database sink no other rule knows: a database client process, a foreign function interface, the name of a
    /// database client library. Test code is the informational twin.
    fn sink(&mut self, what: &str, line: usize) {
        let rule = if self.in_test() {
            rules::UNKNOWN_DB_SINK_TEST
        } else {
            rules::UNKNOWN_DB_SINK
        };
        self.push(rule, line, format!("unknown database sink: {what}"));
    }

    /// The first alias resolution of `segs` that is an escape hatch, as the text of the finding.
    fn resolved_escape(&self, segs: &[String]) -> Option<String> {
        self.cx.aliases.resolutions(segs).iter().find_map(|r| {
            escape_path(r).map(|_| format!("{} (alias of {})", segs.join("::"), r.join("::")))
        })
    }

    /// A call `name(..)` of a single-segment callee that is itself an alias of an escape hatch (`use diesel::dsl::sql as raw;`:
    /// `raw::<Bool>("..")`). Only the callee position is judged: a variable called `raw` is not a call.
    fn alias_call(&mut self, name: &str, line: usize) {
        let hit = self
            .cx
            .aliases
            .of(name)
            .iter()
            .find_map(|t| escape_path(t).map(|_| t.join("::")));
        if let Some(target) = hit {
            self.escape(&format!("{name}(..) (alias of {target})"), line);
        }
    }

    /// S-RAW-0: the migration facility outside the Postgres adapter (inside it is the one allowed place).
    fn migration(&mut self, what: &str, line: usize) {
        if self.cx.in_adapter_sql {
            return;
        }
        let rule = if self.in_test() {
            rules::EMBED_MIGRATIONS_TEST
        } else {
            rules::EMBED_MIGRATIONS
        };
        self.push(
            rule,
            line,
            format!("migration facility outside the Postgres adapter: {what}"),
        );
    }

    /// The method forms of the escape hatches: `SqlLiteral::sql(self, "..")` and `AstPass::push_sql("..")`, one argument.
    fn escape_method(&mut self, name: &str, arity: usize, line: usize) {
        if matches!(name, "sql" | "push_sql" | "push_identifier") && arity == 1 {
            self.escape(&format!(".{name}(..)"), line);
        }
    }

    /// `include_str!` / `include_bytes!` of a SQL file (judged by `tokens`, the arguments of the macro; also called for the
    /// ones inside a free-form macro body, S-RAW-0b).
    fn include_check(&mut self, name: &str, tokens: &TokenStream, line: usize) {
        if name != "include_str" && name != "include_bytes" {
            return;
        }
        let mut lits = Vec::new();
        Self::string_literals(tokens, &mut lits);
        if let Some(file) = lits
            .iter()
            .find(|l| l.to_ascii_lowercase().ends_with(".sql"))
            && let Some(rule) = self.sql_rule(false)
        {
            self.push(rule, line, format!("SQL file included: {file}"));
        }
        // S-RAW-0: the same include is a `sql-file-outside-migrations` finding in production code unless it points into
        // the migrations directory (the path is resolved: relative to this file, or to the crate with env!("CARGO_MANIFEST_DIR"))
        if !self.in_test()
            && let Some(file) = lits.iter().find(|l| crate::sqlfiles::has_sql_ext(l))
        {
            let resolved = crate::sqlfiles::resolve_include(
                self.cx.rel,
                self.cx.crate_dir,
                file,
                tokens_have_ident(tokens, "env"),
            );
            let inside = resolved
                .as_deref()
                .is_some_and(|r| crate::sqlfiles::in_migrations(self.cx.migration_globs, r));
            if !inside {
                self.push(
                    rules::SQL_FILE_OUTSIDE_MIGRATIONS,
                    line,
                    format!("{name}! of a SQL file outside the migrations directory: {file}"),
                );
            }
        }
    }

    /// S-RAW-0b (QA finding 3): a typed binding is not raw SQL only while the string of its declaration is a plain name or
    /// one of a closed list of operators, and only in the modules that list names. Called once per macro invocation.
    fn binding_macro(&mut self, name: &str, tokens: &TokenStream, line: usize) {
        // S-RAW-0e (QA finding 2 of round 3): diesel's HIDDEN macros (`__diesel_infix_operator!` and the other `__diesel_*`, the deprecated
        // `diesel_*_operator!`) splice any operator text and are not on the list of the typed-binding macros: no module may invoke them,
        // the binding modules included (the public `infix_operator!` family is the typed form).
        if HIDDEN_DIESEL_MACROS.contains(&name) || name.starts_with("__diesel_") {
            self.escape(
                &format!("`{name}!` is a hidden macro of diesel that splices operator or function text into the statement (use the public typed macros of the binding modules)"),
                line,
            );
            return;
        }
        if !BINDING_MACROS.contains(&name) {
            return;
        }
        if !self.cx.binding_ok {
            self.escape(
                &format!("typed-binding macro `{name}!` outside the modules of settings.sql_binding_globs"),
                line,
            );
        }
        if matches!(name, "define_sql_function" | "sql_function") {
            // the Rust name of a declared function is its SQL name unless `#[sql_name]` says otherwise: `fn NAME`
            let list: Vec<TokenTree> = tokens.clone().into_iter().collect();
            for pair in list.windows(2) {
                if let (TokenTree::Ident(kw), TokenTree::Ident(fname)) = (&pair[0], &pair[1])
                    && kw == "fn"
                {
                    self.check_dangerous(&idstr(fname), fname.span().start().line);
                }
            }
        }
        if OPERATOR_MACROS.contains(&name) {
            // `infix_operator!(Name, " op ", ReturnType)`: the string literal after the first comma
            let mut commas = 0;
            let mut text = None;
            for token in tokens.clone() {
                match token {
                    TokenTree::Punct(p) if p.as_char() == ',' => commas += 1,
                    TokenTree::Literal(l) if commas == 1 => {
                        text = syn::parse_str::<LitStr>(&l.to_string())
                            .ok()
                            .map(|s| s.value());
                        break;
                    }
                    _ => {}
                }
            }
            match text {
                Some(t) if valid_operator(&t, self.cx.operator_tokens) => {}
                Some(t) => self.escape(
                    &format!("`{name}!` splices {t:?} into the statement: not one of settings.sql_operator_tokens"),
                    line,
                ),
                None => self.escape(
                    &format!("`{name}!` with an operator text the checker cannot read (not a string literal)"),
                    line,
                ),
            }
        }
    }

    /// Every `sql_name = ".."` of a token stream: the name diesel splices into the statement must be a plain identifier.
    fn sql_names(&mut self, tokens: &TokenStream) {
        let list: Vec<TokenTree> = tokens.clone().into_iter().collect();
        for (i, token) in list.iter().enumerate() {
            match token {
                TokenTree::Group(g) => self.sql_names(&g.stream()),
                TokenTree::Ident(id)
                    if id == "sql_name"
                        && matches!(list.get(i + 1), Some(TokenTree::Punct(p)) if p.as_char() == '=') =>
                {
                    let line = id.span().start().line;
                    let value = match list.get(i + 2) {
                        Some(TokenTree::Literal(l)) => syn::parse_str::<LitStr>(&l.to_string())
                            .ok()
                            .map(|s| s.value()),
                        _ => None,
                    };
                    self.sql_name(value.as_deref(), line);
                }
                _ => {}
            }
        }
    }

    /// S-RAW-0c: is this SQL function name on the closed deny-list (`settings.sql_dangerous_functions`)? The schema qualifier is
    /// dropped (`pg_catalog.pg_ls_dir`), and the comparison is case-insensitive.
    fn dangerous_function(&self, name: &str) -> Option<&'a str> {
        let last = name.rsplit('.').next().unwrap_or(name).to_ascii_lowercase();
        self.cx
            .dangerous
            .iter()
            .map(String::as_str)
            .find(|d| match d.strip_suffix('*') {
                Some(prefix) => last.starts_with(&prefix.to_ascii_lowercase()),
                None => last == d.to_ascii_lowercase(),
            })
    }

    fn check_dangerous(&mut self, name: &str, line: usize) {
        if let Some(entry) = self.dangerous_function(name) {
            self.escape(
                &format!(
                    "typed binding of the SQL function `{name}`, which is on settings.sql_dangerous_functions (`{entry}`): it runs SQL given as a value, reaches another server, touches files or the session"
                ),
                line,
            );
        }
    }

    fn sql_name(&mut self, value: Option<&str>, line: usize) {
        if let Some(v) = value {
            self.check_dangerous(v, line);
        }
        match value {
            Some(v) if valid_sql_name(v) => {}
            Some(v) => self.escape(
                &format!("sql_name {v:?} is not a plain (schema-qualified) lower-case identifier: diesel splices it into the statement"),
                line,
            ),
            None => self.escape(
                "sql_name with a value the checker cannot read (not a string literal): diesel splices it into the statement",
                line,
            ),
        }
    }

    /// Does this path (or one of its alias resolutions) end in `Command::new`?
    fn is_command_new(&self, segs: &[String]) -> bool {
        let ends =
            |s: &[String]| s.len() >= 2 && s[s.len() - 2] == "Command" && s[s.len() - 1] == "new";
        ends(segs) || self.cx.aliases.resolutions(segs).iter().any(|r| ends(r))
    }

    /// S-RAW-0b (QA finding 5): a process spawn. The program of a `Command::new("..")` that is a database client is a database
    /// access no SQL rule reads; any other spawn in production code needs the module to be listed in
    /// `settings.process_spawn_globs` (the checker cannot tell what a program does with its arguments).
    fn spawn(&mut self, program: Option<String>, line: usize) {
        match program {
            Some(p) if DB_TOOLS.contains(&program_name(&p).as_str()) => {
                self.sink(&format!("process spawn of the database client `{p}`"), line);
            }
            _ if !self.cx.process_ok => self.sink(
                "`Command::new` outside the modules of settings.process_spawn_globs (a program can run SQL without the application containing any)",
                line,
            ),
            _ => {}
        }
    }

    /// One path (an expression or type path, or one leaf of a `use` tree).
    fn check_path(&mut self, segs: &[String], line: usize, is_use: bool) {
        let Some(first) = segs.first() else { return };
        let first_norm = norm(first);
        let multi = segs.len() >= 2 || is_use;
        // S-RAW-0 (test code too: the twin rules are informational)
        if let Some(what) = escape_path(segs) {
            self.escape(&what, line);
        } else if !is_use && segs.len() >= 2 {
            // S-RAW-0b (QA finding 1): the same path with the names of the workspace's aliases replaced
            // (`use diesel::dsl as d;`: `d::sql` is `diesel::dsl::sql`), judged where it is USED
            if let Some(what) = self.resolved_escape(segs) {
                self.escape(&what, line);
            }
        }
        if let Some(what) = migration_path(segs, is_use) {
            self.migration(&what, line);
        } else if !is_use && segs.len() >= 2 {
            for resolved in self.cx.aliases.resolutions(segs) {
                if let Some(what) = migration_path(&resolved, false) {
                    self.migration(&format!("{} (via {what})", segs.join("::")), line);
                    break;
                }
            }
        }
        if multi && self.cx.banned.contains(&first_norm) {
            self.push(
                rules::BANNED_USE,
                line,
                format!("banned crate {first_norm} (ci/baselines/banned-crates.txt)"),
            );
        }
        if self.in_test() {
            return;
        }
        if multi && self.cx.forbidden.contains(&first_norm) {
            let layer = self.cx.layer.unwrap_or("?");
            self.push(
                rules::FORBIDDEN_USE,
                line,
                format!("{first_norm} used in a {layer} file"),
            );
        }
        if !self.cx.in_adapter_sql {
            let joined = segs.join("::");
            let handle = segs.iter().any(|s| HANDLE_NAMES.contains(&s.as_str()))
                || (first_norm == "sqlx" && segs.len() >= 2)
                || (first_norm == "tokio_postgres"
                    && segs.iter().any(|s| s == "Client" || s == "Transaction"));
            if handle {
                self.push(
                    rules::DB_HANDLE,
                    line,
                    format!("database handle outside the adapter: {joined}"),
                );
            }
            let n = segs.len();
            let escape = (first_norm == "sea_query" && n >= 2)
                || (n >= 2
                    && matches!(
                        (segs[n - 2].as_str(), segs[n - 1].as_str()),
                        ("Statement", "from_string" | "from_sql_and_values")
                            | (
                                "Expr" | "Func",
                                "cust" | "cust_with_values" | "cust_with_expr"
                            )
                    ));
            if escape {
                self.push(
                    rules::ORM_ESCAPE,
                    line,
                    format!("ORM escape hatch: {joined}"),
                );
            }
        }
        self.check_edge(segs, line);
    }

    /// A target of an edge: what it is called, its layer, and its identity (crate + top-level module), which
    /// `same_layer = "deny"` compares with the identity of the file that makes the reference.
    fn root_target(&self) -> Target {
        (
            "the crate root".to_string(),
            self.ci.root_layer.clone(),
            format!("{}::", self.ci.name_norm),
        )
    }

    fn top_target(&self, name: &str) -> Target {
        match self.ci.top_layer.get(name) {
            Some(layer) => (
                format!("module {name}"),
                layer.clone(),
                if self.ci.uniform {
                    format!("{}::", self.ci.name_norm)
                } else {
                    format!("{}::{name}", self.ci.name_norm)
                },
            ),
            None => self.root_target(),
        }
    }

    fn source_id(&self) -> String {
        if self.ci.uniform {
            return format!("{}::", self.ci.name_norm);
        }
        format!(
            "{}::{}",
            self.ci.name_norm,
            self.cx.modpath.first().map_or("", String::as_str)
        )
    }

    fn check_edge(&mut self, segs: &[String], line: usize) {
        let Some(from) = self.cx.layer else { return };
        let target: Option<Target> = match segs[0].as_str() {
            "crate" => segs.get(1).map(|name| {
                if self.ci.top_names.contains(name) {
                    self.top_target(name)
                } else {
                    self.root_target()
                }
            }),
            "super" => {
                let supers = segs.iter().take_while(|s| *s == "super").count();
                let mut path = self.cx.modpath.clone();
                path.extend(self.inline.iter().cloned());
                if supers > path.len() || supers < path.len() {
                    None
                } else {
                    match segs.get(supers) {
                        Some(name) if self.ci.top_names.contains(name) => {
                            Some(self.top_target(name))
                        }
                        _ => Some(self.root_target()),
                    }
                }
            }
            "self" => None,
            first => {
                if self.cx.is_root && segs.len() >= 2 && self.ci.top_names.contains(first) {
                    Some(self.top_target(first))
                } else {
                    let n = norm(first);
                    match self.world.crate_layers.get(&n) {
                        Some(layer) if n != self.ci.name_norm => Some((
                            format!("crate {n}"),
                            Some(layer.clone()),
                            format!("crate {n}"),
                        )),
                        _ => None,
                    }
                }
            }
        };
        let Some((what, Some(to), target_id)) = target else {
            return;
        };
        if to == from {
            // same layer: free unless the layer says `same_layer = "deny"`, and then only inside one module
            if self.world.deny_same.contains(from) && target_id != self.source_id() {
                self.push(
                    rules::LAYER_EDGE,
                    line,
                    format!(
                        "{from} -> {to} between different modules is denied (same_layer = \"deny\"; {what})"
                    ),
                );
            }
        } else if !self.world.edges.contains(&(from.to_string(), to.clone())) {
            self.push(
                rules::LAYER_EDGE,
                line,
                format!("{from} -> {to} is not an allowed edge ({what})"),
            );
        }
    }

    /// Every string literal of a token stream (nested groups included).
    fn string_literals(tokens: &TokenStream, out: &mut Vec<String>) {
        for token in tokens.clone() {
            match token {
                TokenTree::Literal(l) => {
                    if let Ok(s) = syn::parse_str::<LitStr>(&l.to_string()) {
                        out.push(s.value());
                    }
                }
                TokenTree::Group(g) => Self::string_literals(&g.stream(), out),
                _ => {}
            }
        }
    }

    /// Every string literal of a token stream, space separated.
    fn string_literals_into(tokens: &TokenStream, out: &mut String) {
        let mut all = Vec::new();
        Self::string_literals(tokens, &mut all);
        for s in all {
            out.push_str(&s);
            out.push(' ');
        }
    }

    /// The fallback for a macro body that is not a comma list of expressions (`tokio::select! { .. }`, tracing's
    /// `name = %expr`, `macro_rules!` bodies): walk the token tree and count what a syn visit would have:
    /// string literals, `.call(..)` shapes, `a::b::c` paths, `use` trees and nested macro calls.
    fn scan_tokens(&mut self, tokens: TokenStream) {
        let before = self.out.len();
        self.scan_tokens_in(tokens.clone(), false);
        // S-RAW-0b (QA finding 1, fail closed): a macro body the parser cannot read is only a token tree, and an escape hatch
        // can hide in it in a spelling the token walk does not know. In a file that mentions diesel, a body that holds the
        // name of an escape hatch and produced no escape finding of its own is itself a finding. False positives: a helper of
        // the file's own called `sql(..)` / `sql_query` inside a free-form macro of a file that also mentions diesel.
        if self.cx.diesel_file
            && !self.out[before..].iter().any(|f| {
                matches!(
                    f.rule,
                    rules::DIESEL_RAW_ESCAPE | rules::DIESEL_RAW_ESCAPE_TEST
                )
            })
            && let Some((name, line)) = lexical_escape(&tokens)
        {
            self.escape(
                &format!(
                    "`{name}` in a macro body the parser cannot read (read lexically, fail closed)"
                ),
                line,
            );
        }
    }

    /// `paths_only`: attributes (`derive(sqlx::FromRow)`): paths of two or more segments only.
    fn scan_tokens_in(&mut self, tokens: TokenStream, paths_only: bool) {
        let list: Vec<TokenTree> = tokens.into_iter().collect();
        let is_punct = |t: Option<&TokenTree>, c: char| matches!(t, Some(TokenTree::Punct(p)) if p.as_char() == c);
        let mut i = 0;
        while i < list.len() {
            let token = &list[i];
            match token {
                TokenTree::Literal(l) if !paths_only => {
                    let text = l.to_string();
                    let line = l.span().start().line;
                    if (text.starts_with('"') || text.starts_with('r'))
                        && let Ok(s) = syn::parse_str::<LitStr>(&text)
                    {
                        self.literal(&s.value(), line);
                    } else if (text.starts_with("b\"") || text.starts_with("br"))
                        && let Ok(s) = syn::parse_str::<syn::LitByteStr>(&text)
                    {
                        self.literal(&String::from_utf8_lossy(&s.value()), line);
                    }
                }
                TokenTree::Ident(id) => {
                    let line = id.span().start().line;
                    if id == "use" && !paths_only {
                        // `use a::{b, c};` inside a macro body: parse it as a use tree
                        let end = list[i..]
                            .iter()
                            .position(|t| matches!(t, TokenTree::Punct(p) if p.as_char() == ';'))
                            .map_or(list.len(), |p| i + p);
                        let body: TokenStream = list[i + 1..end].iter().cloned().collect();
                        if let Ok(tree) = syn::parse2::<UseTree>(body) {
                            let mut leaves = Vec::new();
                            flatten(&tree, &mut Vec::new(), &mut leaves);
                            for (segs, line) in leaves {
                                self.check_path(&segs, line, true);
                            }
                            i = end + 1;
                            continue;
                        }
                    }
                    let after_dot = i > 0 && is_punct(list.get(i - 1), '.');
                    let after_dollar = i > 0 && is_punct(list.get(i - 1), '$');
                    let id_s = idstr(id);
                    let mut segs = vec![id_s.clone()];
                    let mut j = i + 1;
                    while is_punct(list.get(j), ':')
                        && is_punct(list.get(j + 1), ':')
                        && let Some(TokenTree::Ident(next)) = list.get(j + 2)
                    {
                        segs.push(idstr(next));
                        j += 3;
                    }
                    // S-RAW-0b: `Command::new(..)` of a macro body
                    if !paths_only
                        && !after_dot
                        && !after_dollar
                        && segs.len() >= 2
                        && let Some(TokenTree::Group(g)) = list.get(j)
                        && g.delimiter() == Delimiter::Parenthesis
                        && self.is_command_new(&segs)
                    {
                        self.spawn(first_string_token(g), line);
                    }
                    // the path form of a call inside a macro body: `Client::execute(c, sql, &[])`,
                    // `<C as GenericClient>::query(c, sql, &[])` (the receiver is the first argument)
                    let after_path =
                        i >= 2 && is_punct(list.get(i - 1), ':') && is_punct(list.get(i - 2), ':');
                    if !paths_only
                        && !after_dot
                        && !after_dollar
                        && (segs.len() >= 2 || after_path)
                        && let Some(last) = segs.last()
                        && let Some(TokenTree::Group(g)) = list.get(j)
                        && g.delimiter() == Delimiter::Parenthesis
                    {
                        let arity = token_arity(g);
                        let words = || {
                            let mut w = String::new();
                            token_words(g.stream(), &mut w);
                            w
                        };
                        if arity >= 1 && call_matches(last, arity - 1, &words) {
                            self.call(last, line);
                        }
                    }
                    let macro_call = is_punct(list.get(j), '!')
                        && matches!(list.get(j + 1), Some(TokenTree::Group(_)));
                    // S-RAW-0 inside a macro body: the bare `sql_query(..)`, `sql(..)`, `sql::<T>(..)` and `embed_migrations!`
                    if !paths_only
                        && !after_dot
                        && !after_dollar
                        && segs.len() == 1
                        && !(i > 0 && matches!(&list[i - 1], TokenTree::Ident(p) if p == "fn"))
                    {
                        let group = match list.get(j) {
                            Some(TokenTree::Group(g))
                                if g.delimiter() == Delimiter::Parenthesis =>
                            {
                                Some(token_arity(g))
                            }
                            _ => None,
                        };
                        let turbofish = is_punct(list.get(j), ':')
                            && is_punct(list.get(j + 1), ':')
                            && is_punct(list.get(j + 2), '<');
                        if id_s == "sql_query" && group.is_some_and(|a| a >= 1)
                            || id_s == "sql" && (turbofish || group == Some(1))
                        {
                            self.escape(&format!("{id_s}(..)"), line);
                        } else if group.is_some() || turbofish {
                            // S-RAW-0b: a call of a name that stands for an escape hatch (`use diesel::dsl::sql as raw;`)
                            self.alias_call(&id_s, line);
                        }
                        if id_s == "embed_migrations" && macro_call {
                            self.migration("embed_migrations!", line);
                        }
                    }
                    if !after_dot && !after_dollar && (segs.len() >= 2 || macro_call && !paths_only)
                    {
                        if segs.len() >= 2 {
                            self.check_path(&segs, line, false);
                        }
                        if macro_call
                            && !paths_only
                            && let Some(TokenTree::Group(g)) = list.get(j + 1)
                        {
                            let macro_name = segs.last().cloned().unwrap_or_default();
                            self.binding_macro(&macro_name, &g.stream(), line);
                            if matches!(
                                macro_name.as_str(),
                                "include_str" | "include_bytes" | "include"
                            ) {
                                self.include_check(&macro_name, &g.stream(), line);
                                self.include_depth += 1;
                                self.scan_tokens_in(g.stream(), false);
                                self.include_depth -= 1;
                                i = j + 2;
                                continue;
                            }
                            self.macros.push(macro_name);
                            self.scan_tokens_in(g.stream(), false);
                            self.macros.pop();
                            i = j + 2;
                            continue;
                        }
                    }
                    i = j;
                    continue;
                }
                TokenTree::Group(g) => {
                    if !paths_only
                        && g.delimiter() == Delimiter::Parenthesis
                        && i >= 2
                        && let (TokenTree::Punct(dot), TokenTree::Ident(name)) =
                            (&list[i - 2], &list[i - 1])
                        && dot.as_char() == '.'
                    {
                        let arity = token_arity(g);
                        let name = idstr(name);
                        let words = || {
                            let mut w = String::new();
                            token_words(g.stream(), &mut w);
                            w
                        };
                        if call_matches(&name, arity, &words) {
                            self.call(&name, list[i - 1].span().start().line);
                        }
                        self.escape_method(&name, arity, list[i - 1].span().start().line);
                    }
                    self.scan_tokens_in(g.stream(), paths_only);
                }
                _ => {}
            }
            i += 1;
        }
    }
}

/// The first string literal at the top level of a parenthesised token group (`Command::new("psql")`).
fn first_string_token(g: &proc_macro2::Group) -> Option<String> {
    match g.stream().into_iter().next() {
        Some(TokenTree::Literal(l)) => syn::parse_str::<LitStr>(&l.to_string())
            .ok()
            .map(|s| s.value()),
        _ => None,
    }
}

/// The first identifier of a token stream that names an escape hatch of diesel, wherever it stands (the fail-closed reading of
/// a macro body the parser cannot read): `sql_query`, `push_sql`, `push_identifier`, the type names of [`ESCAPE_TYPES`], and
/// `sql` when it is a path segment (`a::sql`, `sql::<T>`) or called.
fn lexical_escape(tokens: &TokenStream) -> Option<(String, usize)> {
    let list: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let punct =
        |t: Option<&TokenTree>, c: char| matches!(t, Some(TokenTree::Punct(p)) if p.as_char() == c);
    for (i, token) in list.iter().enumerate() {
        match token {
            TokenTree::Ident(id) => {
                let name = idstr(id);
                let path_segment =
                    (i >= 2 && punct(list.get(i - 1), ':') && punct(list.get(i - 2), ':'))
                        || (punct(list.get(i + 1), ':') && punct(list.get(i + 2), ':'));
                let called = matches!(list.get(i + 1), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis);
                let hit = matches!(name.as_str(), "sql_query" | "push_sql" | "push_identifier")
                    || ESCAPE_TYPES.contains(&name.as_str())
                    || (name == "sql" && (path_segment || called));
                // `fn sql(..)` DEFINES a helper of the file's own: it is not a use of the escape hatch
                let defines = i > 0 && matches!(&list[i - 1], TokenTree::Ident(p) if p == "fn");
                if hit && !defines {
                    return Some((name, id.span().start().line));
                }
            }
            TokenTree::Group(g) => {
                if let Some(found) = lexical_escape(&g.stream()) {
                    return Some(found);
                }
            }
            _ => {}
        }
    }
    None
}

/// Number of comma-separated arguments of a parenthesised token group.
fn token_arity(g: &proc_macro2::Group) -> usize {
    let commas = g
        .stream()
        .into_iter()
        .filter(|t| matches!(t, TokenTree::Punct(p) if p.as_char() == ','))
        .count();
    if g.stream().is_empty() { 0 } else { commas + 1 }
}

fn flatten(tree: &UseTree, prefix: &mut Vec<String>, out: &mut Vec<(Vec<String>, usize)>) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(idstr(&p.ident));
            flatten(&p.tree, prefix, out);
            prefix.pop();
        }
        UseTree::Name(n) => {
            let mut v = prefix.clone();
            if n.ident != "self" {
                v.push(idstr(&n.ident));
            }
            out.push((v, n.ident.span().start().line));
        }
        UseTree::Rename(r) => {
            let mut v = prefix.clone();
            if r.ident != "self" {
                v.push(idstr(&r.ident));
            }
            out.push((v, r.ident.span().start().line));
        }
        UseTree::Glob(g) => out.push((prefix.clone(), g.star_token.spans[0].start().line)),
        UseTree::Group(g) => {
            for item in &g.items {
                flatten(item, prefix, out);
            }
        }
    }
}

macro_rules! scoped {
    ($($method:ident $ty:ty => $walk:path),* $(,)?) => {
        $(fn $method(&mut self, node: &'ast $ty) {
            let test = is_test_attrs(&node.attrs);
            if test { self.test_depth += 1; }
            $walk(self, node);
            if test { self.test_depth -= 1; }
        })*
    };
}

impl<'ast> Visit<'ast> for Visitor<'_> {
    scoped! {
        visit_item_struct syn::ItemStruct => visit::visit_item_struct,
        visit_item_enum syn::ItemEnum => visit::visit_item_enum,
        visit_item_const syn::ItemConst => visit::visit_item_const,
        visit_item_static syn::ItemStatic => visit::visit_item_static,
        visit_item_trait syn::ItemTrait => visit::visit_item_trait,
        visit_impl_item_fn syn::ImplItemFn => visit::visit_impl_item_fn,
        visit_impl_item_const syn::ImplItemConst => visit::visit_impl_item_const,
        visit_trait_item_fn syn::TraitItemFn => visit::visit_trait_item_fn,
    }

    /// S-RAW-0c: `#[macro_export]` (also under `cfg_attr`) makes a macro usable from another crate. S-RAW-12d measured that clippy reports a
    /// disallowed call that such an expansion makes (at the call site); the rule stays as the twin of the compiler guard.
    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        if !self.in_test()
            && !is_test_attrs(&node.attrs)
            && node.attrs.iter().any(|a| {
                a.path().is_ident("macro_export") || {
                    let mut text = String::new();
                    if let Meta::List(l) = &a.meta
                        && a.path().is_ident("cfg_attr")
                    {
                        text = l.tokens.to_string();
                    }
                    text.split(|c: char| !c.is_alphanumeric() && c != '_')
                        .any(|w| w == "macro_export")
                }
            })
        {
            let line = node
                .mac
                .path
                .segments
                .first()
                .map_or(0, |s| s.ident.span().start().line);
            self.push(
                rules::EXPORTED_MACRO,
                line,
                "`#[macro_export]`: a macro that another crate can expand leaves its crate (the compiler-resolved raw-SQL guard reports a banned call that the expansion makes at the call site, S-RAW-12d; the rule is its twin)".into(),
            );
        }
        visit::visit_item_macro(self, node);
    }

    /// S-RAW-0c: `#[proc_macro]` / `#[proc_macro_derive]` / `#[proc_macro_attribute]` functions (the manifest rule reads `proc-macro = true`).
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let test = is_test_attrs(&node.attrs);
        if test {
            self.test_depth += 1;
        }
        // S-RAW-0d: a typed-library file holds declarations only: a free function with a body (a `fn main`, a helper that builds
        // text) is not one. The glue methods of an `impl` / trait (the extension traits of the operators) are items of their own.
        if self.cx.library {
            self.escape(
                &format!(
                    "a free function with a body (`fn {}`) in a typed-library file (settings.sql_library_files holds declarations only)",
                    node.sig.ident
                ),
                node.sig.ident.span().start().line,
            );
        }
        if !self.in_test()
            && node.attrs.iter().any(|a| {
                a.path().is_ident("proc_macro")
                    || a.path().is_ident("proc_macro_derive")
                    || a.path().is_ident("proc_macro_attribute")
            })
        {
            self.push(
                rules::EXPORTED_MACRO,
                node.sig.ident.span().start().line,
                "a proc-macro function: its expansion leaves its crate (a call built from text inside it is no path the compiler-resolved raw-SQL guard can resolve)".into(),
            );
        }
        visit::visit_item_fn(self, node);
        if test {
            self.test_depth -= 1;
        }
    }

    /// S-RAW-0c: a hand-written `QueryFragment` writes SQL text through `AstPass::push_sql` (the compiler guard sees the call; this is
    /// the scan's second line). Only the modules of `settings.sql_binding_globs` may implement it.
    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        let test = is_test_attrs(&node.attrs);
        if test {
            self.test_depth += 1;
        }
        if let Some((_, path, _)) = &node.trait_
            && path
                .segments
                .last()
                .is_some_and(|s| s.ident == "QueryFragment")
            && (!self.cx.binding_ok || self.cx.library)
        {
            self.escape(
                if self.cx.library {
                    "`impl QueryFragment` in a typed-library file (settings.sql_library_files holds declarations only): a hand-written query fragment writes SQL text"
                } else {
                    "`impl QueryFragment` outside the modules of settings.sql_binding_globs: a hand-written query fragment writes SQL text"
                },
                node.impl_token.span.start().line,
            );
        }
        // S-RAW-0f: the ONE `impl SimpleConnection` that does nothing (`[[inert_connection_impl]]`: file, type and the tokens of the whole
        // item pinned). Its trait path is not a finding; its generics, its `Self` type and every item of its body are still judged.
        let simple_trait = node.trait_.as_ref().is_some_and(|(_, path, _)| {
            path.segments
                .last()
                .is_some_and(|s| s.ident == "SimpleConnection" || s.ident == "SimpleAsyncConnection")
        });
        match simple_trait.then(|| self.inert_entry(node)).flatten() {
            Some(entry) => {
                self.inert_used.push(entry);
                for attr in &node.attrs {
                    self.visit_attribute(attr);
                }
                self.visit_generics(&node.generics);
                self.visit_type(&node.self_ty);
                for item in &node.items {
                    self.visit_impl_item(item);
                }
            }
            None => visit::visit_item_impl(self, node),
        }
        if test {
            self.test_depth -= 1;
        }
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        let test = is_test_attrs(&node.attrs);
        if test {
            self.test_depth += 1;
        }
        let inline = node.content.is_some();
        // S-RAW-0d: a module of a typed-library file (inline code the declarations-only rule cannot read at a glance, or a file that
        // `mod x;` pulls in under the exemption's name) is not a declaration
        if self.cx.library {
            self.escape(
                &format!(
                    "a `mod {}` in a typed-library file (settings.sql_library_files holds declarations only)",
                    node.ident
                ),
                node.ident.span().start().line,
            );
        }
        if inline {
            self.inline.push(node.ident.to_string());
        }
        visit::visit_item_mod(self, node);
        if inline {
            self.inline.pop();
        }
        if test {
            self.test_depth -= 1;
        }
    }

    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        let test = is_test_attrs(&node.attrs);
        if test {
            self.test_depth += 1;
        }
        let mut leaves = Vec::new();
        flatten(&node.tree, &mut Vec::new(), &mut leaves);
        for (segs, line) in leaves {
            self.check_path(&segs, line, true);
        }
        if test {
            self.test_depth -= 1;
        }
    }

    fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
        // `extern crate sqlx as db;` names the crate once, like a `use`; the alias is not followed
        let test = is_test_attrs(&node.attrs);
        if test {
            self.test_depth += 1;
        }
        if node.ident != "self" {
            self.check_path(&[idstr(&node.ident)], node.ident.span().start().line, true);
        }
        if test {
            self.test_depth -= 1;
        }
    }

    /// `extern "C" { fn PQexec(..); }` and every other foreign-function block: libpq (or any database client library) can be
    /// reached without a crate, so a block outside `settings.ffi_extern_globs` is a finding, and a database client function or
    /// `#[link(name = "pq")]` is one wherever it stands. `extern "SQL"` is diesel's own (`#[declare_sql_function]`).
    fn visit_item_foreign_mod(&mut self, node: &'ast syn::ItemForeignMod) {
        let test = is_test_attrs(&node.attrs);
        if test {
            self.test_depth += 1;
        }
        let line = node.abi.extern_token.span.start().line;
        let abi = node.abi.name.as_ref().map(LitStr::value);
        if abi.as_deref() == Some("SQL") {
            for item in &node.items {
                if let syn::ForeignItem::Fn(f) = item {
                    self.check_dangerous(&idstr(&f.sig.ident), f.sig.ident.span().start().line);
                }
            }
            if node.attrs.iter().any(|a| {
                a.path()
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "declare_sql_function")
            }) && !self.cx.binding_ok
            {
                self.escape(
                    "typed-binding attribute `declare_sql_function` outside the modules of settings.sql_binding_globs",
                    line,
                );
            }
        } else {
            if !self.cx.ffi_ok {
                self.sink(
                    "a foreign-function `extern` block outside the modules of settings.ffi_extern_globs",
                    line,
                );
            }
            for item in &node.items {
                let name = match item {
                    syn::ForeignItem::Fn(f) => Some(idstr(&f.sig.ident)),
                    syn::ForeignItem::Static(s) => Some(idstr(&s.ident)),
                    _ => None,
                };
                if let Some(name) = name
                    && DB_FFI_PREFIXES.iter().any(|p| name.starts_with(p))
                {
                    self.sink(
                        &format!("foreign function `{name}` of a database client library"),
                        line,
                    );
                }
            }
            for attr in &node.attrs {
                if attr.path().is_ident("link")
                    && let Meta::List(list) = &attr.meta
                {
                    let mut text = String::new();
                    Self::string_literals_into(&list.tokens, &mut text);
                    let lower = text.to_ascii_lowercase();
                    if DB_LINK_NAMES.iter().any(|n| lower.contains(n)) {
                        self.sink(
                            &format!("#[link] of a database client library: {text}"),
                            line,
                        );
                    }
                }
            }
        }
        visit::visit_item_foreign_mod(self, node);
        if test {
            self.test_depth -= 1;
        }
    }

    // Attributes (doc comments, serde, ..) are not code, except `derive(..)` and `cfg_attr(.., derive(..))`:
    // `#[derive(sqlx::FromRow)]` on a domain type is a persistence dependency.
    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        let path = node.path();
        // S-RAW-0b: `#[sql_name = ".."]` on a function or column declaration is spliced into the statement
        if path.is_ident("sql_name")
            && let Meta::NameValue(nv) = &node.meta
        {
            let line = path.segments[0].ident.span().start().line;
            let value = match &nv.value {
                Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(s),
                    ..
                }) => Some(s.value()),
                _ => None,
            };
            self.sql_name(value.as_deref(), line);
            return;
        }
        let Meta::List(list) = &node.meta else { return };
        if path.is_ident("derive") {
            self.scan_tokens_in(list.tokens.clone(), true);
        } else if path.is_ident("cfg_attr") {
            // `cfg_attr(test, ..)` applies in test builds only
            let tokens = list.tokens.clone();
            let first_is_test = tokens
                .clone()
                .into_iter()
                .next()
                .is_some_and(|t| matches!(t, TokenTree::Ident(i) if i == "test"));
            if !first_is_test {
                self.scan_tokens_in(tokens, true);
            }
        }
    }

    fn visit_lit_cstr(&mut self, node: &'ast syn::LitCStr) {
        // S-RAW-0c (QA finding 12): `c"SELECT .."` is a literal like the others
        self.literal(&node.value().to_string_lossy(), node.span().start().line);
    }

    fn visit_lit_byte_str(&mut self, node: &'ast syn::LitByteStr) {
        self.literal(
            &String::from_utf8_lossy(&node.value()),
            node.span().start().line,
        );
    }

    fn visit_path(&mut self, node: &'ast Path) {
        if let Some(first) = node.segments.first() {
            let segs: Vec<String> = node.segments.iter().map(|s| idstr(&s.ident)).collect();
            self.check_path(&segs, first.ident.span().start().line, false);
        }
        visit::visit_path(self, node);
    }

    fn visit_lit_str(&mut self, node: &'ast LitStr) {
        self.literal(&node.value(), node.span().start().line);
    }

    /// A path in expression position that is not a callee: a method path used as a function VALUE
    /// (`let g = tokio_postgres::Client::batch_execute;`, S-RAW-0b QA finding 6), and the `AstPass` text methods spelled with a
    /// qualified self type (`<AstPass<Pg>>::push_sql`, whose path is the single segment `push_sql`, QA finding 2).
    fn visit_expr_path(&mut self, node: &'ast ExprPath) {
        let is_callee = std::ptr::from_ref(node) as usize == self.callee;
        if let Some(last) = node.path.segments.last() {
            let name = idstr(&last.ident);
            let line = last.ident.span().start().line;
            if node.qself.is_some()
                && AST_PASS_METHODS.contains(&name.as_str())
                && node.path.segments.len() == 1
            {
                self.escape(&format!("<..>::{name}"), line);
            }
            let n = node.path.segments.len();
            if !is_callee && n >= 2 && call_min_args(&name).is_some() {
                let owner = idstr(&node.path.segments[n - 2].ident);
                if DRIVER_TYPES.contains(&owner.as_str()) {
                    self.call(&name, line);
                }
            }
        }
        visit::visit_expr_path(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let name = idstr(&node.method);
        let words = || {
            let mut w = String::new();
            node.args.iter().for_each(|a| expr_words(a, &mut w));
            w
        };
        if call_matches(&name, node.args.len(), &words) {
            self.call(&name, node.method.span().start().line);
        }
        self.escape_method(&name, node.args.len(), node.method.span().start().line);
        visit::visit_expr_method_call(self, node);
    }

    /// The path form of a method call (UFCS): `Client::execute(&c, sql, &[])`, `<C as GenericClient>::query(c, ..)`:
    /// the receiver is the first argument, so the call needs one argument more than the method form.
    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let Expr::Path(p) = &*node.func {
            self.callee = std::ptr::from_ref(p) as usize;
        }
        if let Expr::Path(p) = &*node.func
            && (p.path.segments.len() >= 2 || p.qself.is_some())
            && let Some(last) = p.path.segments.last()
        {
            let name = idstr(&last.ident);
            let words = || {
                let mut w = String::new();
                node.args.iter().skip(1).for_each(|a| expr_words(a, &mut w));
                w
            };
            if !node.args.is_empty() && call_matches(&name, node.args.len() - 1, &words) {
                self.call(&name, last.ident.span().start().line);
            }
        }
        // S-RAW-0b: `Command::new(..)` (also `std::process::Command::new`, an alias of `Command`)
        if let Expr::Path(p) = &*node.func
            && p.qself.is_none()
            && p.path.segments.len() >= 2
        {
            let segs: Vec<String> = p.path.segments.iter().map(|s| idstr(&s.ident)).collect();
            if self.is_command_new(&segs) {
                let literal = match node.args.first() {
                    Some(Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Str(s),
                        ..
                    })) => Some(s.value()),
                    _ => None,
                };
                let line = p
                    .path
                    .segments
                    .last()
                    .map_or(0, |s| s.ident.span().start().line);
                self.spawn(literal, line);
            }
        }
        // S-RAW-0: the calls `check_path` cannot see by their path alone: the bare `sql_query(..)` / `sql(..)` of a glob or
        // aliased import, and `alias::sql::<T>(..)` (a path whose second-to-last segment is not `dsl`)
        if let Expr::Path(p) = &*node.func
            && p.qself.is_none()
            && let Some(last) = p.path.segments.last()
        {
            let n = p.path.segments.len();
            let turbofish = !last.arguments.is_empty();
            let name = idstr(&last.ident);
            let line = last.ident.span().start().line;
            let named_dsl = n >= 2
                && matches!(
                    idstr(&p.path.segments[n - 2].ident).as_str(),
                    "dsl" | "sql_literal" | "diesel"
                );
            // a path the alias table resolves to an escape hatch was judged (once) by `check_path` already
            let resolved = n >= 2 && {
                let segs: Vec<String> = p.path.segments.iter().map(|s| idstr(&s.ident)).collect();
                escape_path(&segs).is_some() || self.resolved_escape(&segs).is_some()
            };
            if (n == 1 && name == "sql_query" && !node.args.is_empty()
                || n == 1 && name == "sql" && (turbofish || node.args.len() == 1)
                || n >= 2 && name == "sql" && turbofish && !named_dsl)
                && !resolved
            {
                self.escape(&format!("{name}(..)"), line);
            } else if n == 1 {
                // S-RAW-0b: a call of a name that stands for an escape hatch (`use diesel::dsl::sql as raw;`)
                self.alias_call(&name, line);
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast ExprBinary) {
        let add = matches!(node.op, BinOp::Add(_));
        if add {
            self.add_depth += 1;
        }
        visit::visit_expr_binary(self, node);
        if add {
            self.add_depth -= 1;
        }
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        self.visit_path(&node.path);
        let name = node
            .path
            .segments
            .last()
            .map(|s| idstr(&s.ident))
            .unwrap_or_default();
        let line = node
            .path
            .segments
            .last()
            .map_or(0, |s| s.ident.span().start().line);
        // S-RAW-0d: a typed-library file invokes the typed-declaration macros and no other
        if self.cx.library && !LIBRARY_MACROS.contains(&name.as_str()) {
            self.escape(
                &format!("macro `{name}!` in a typed-library file (settings.sql_library_files holds declarations only)"),
                line,
            );
        }
        // SQL kept in a .sql file and pulled in at compile time is SQL in this file
        let include = matches!(name.as_str(), "include_str" | "include_bytes" | "include");
        if include {
            self.include_check(&name, &node.tokens, line);
            self.include_depth += 1;
        }
        // S-RAW-0b: the text a typed binding splices into the statement (`#[sql_name = ".."]`, an operator string) is read in
        // every macro, once per outermost macro (its tokens hold the nested ones)
        if self.macros.is_empty() {
            self.sql_names(&node.tokens);
        }
        self.binding_macro(&name, &node.tokens, line);
        // S-RAW-0: a bare `embed_migrations!` (the qualified form is a path the visitor above already judged)
        if name == "embed_migrations" && node.path.segments.len() == 1 {
            self.migration("embed_migrations!", line);
        }
        self.macros.push(name.clone());
        let parsed = Punctuated::<Expr, Token![,]>::parse_terminated.parse2(node.tokens.clone());
        match parsed {
            Ok(args) => {
                // concat!("SELECT a, ", "b ", "FROM t"): the fragments are one statement
                let mut joined_sql = false;
                if name == "concat" {
                    let parts: Vec<String> = args
                        .iter()
                        .filter_map(|a| match a {
                            Expr::Lit(syn::ExprLit {
                                lit: syn::Lit::Str(s),
                                ..
                            }) => Some(s.value()),
                            _ => None,
                        })
                        .collect();
                    let joined = parts.join(" ");
                    if parts.len() > 1 && self.concat_sql == 0 && is_sql(&joined) {
                        let shown: String = joined
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" ")
                            .chars()
                            .take(60)
                            .collect();
                        self.sql_text(&shown, &joined, line, true);
                        joined_sql = true;
                    }
                }
                if joined_sql {
                    self.concat_sql += 1;
                }
                for arg in &args {
                    self.visit_expr(arg);
                }
                if joined_sql {
                    self.concat_sql -= 1;
                }
            }
            Err(_) => self.scan_tokens(node.tokens.clone()),
        }
        self.macros.pop();
        if include {
            self.include_depth -= 1;
        }
    }
}

/// Whether a `"vezha."` literal has the SHAPE of a NATS subject (VEZHA-36 O1b QA): `vezha.<family>.<rest>`, at least two tokens after
/// `vezha.` (every subject of the registry has: `vezha.cmd.<id>`, `vezha.telemetry.accepted`, a prefix such as `vezha.cmd.`). Two
/// kinds of literal start with `vezha.` and are not subjects, and counted as findings (11 rows of the baseline) until now: the names
/// of the `MODE` values (`vezha.businessapi`: one token after `vezha.`) and the advisory-lock names (`vezha.metrics.partitions`,
/// `vezha.metrics.retention.<table>`: the `metrics` family is the database's, no subject has it).
fn is_subject_shape(value: &str) -> bool {
    let after = value.strip_prefix("vezha.").unwrap_or("");
    after.split_once('.').is_some() && !after.starts_with("metrics.")
}

#[cfg(test)]
mod subject_shape_tests {
    use super::is_subject_shape;

    #[test]
    fn a_subject_has_a_family_and_a_rest_and_a_name_or_a_lock_has_not() {
        for subject in [
            "vezha.cmd.x",
            "vezha.cmd.",
            "vezha.cmd.{id}",
            "vezha.tunnel-out.s.k",
            "vezha.telemetry.accepted",
            "vezha.alert_rules.changed",
            "vezha.alert-evaluator.presence",
            "vezha.incident.started",
            "vezha.notification.request",
            "vezha.config.",
            "vezha.unknown.family",
        ] {
            assert!(is_subject_shape(subject), "{subject}");
        }
        for not_subject in [
            "vezha.businessapi",
            "vezha.enrollment",
            "vezha.alertevaluator",
            "vezha.dbmigrator",
            "vezha.metrics.partitions",
            "vezha.metrics.rollup",
            "vezha.metrics.retention.{}",
            "vezha.",
            "vezha.x",
        ] {
            assert!(!is_subject_shape(not_subject), "{not_subject}");
        }
    }
}

/// S-RAW-0: the three new rules, one planted case and one compliant case each, on the visitor itself (the fixtures and
/// scripts/ci/test-arch-gate.sh prove the same on whole trees).
#[cfg(test)]
mod s_raw0_tests {
    use super::*;

    /// (rule, count) of the S-RAW-0 rules for one source text.
    fn run(src: &str, test_file: bool, adapter: bool) -> BTreeMap<&'static str, usize> {
        run_with(src, test_file, adapter, &[], false)
    }

    pub(super) fn run_with_pub(
        src: &str,
        test_file: bool,
        adapter: bool,
        others: &[&str],
        binding_ok: bool,
    ) -> BTreeMap<&'static str, usize> {
        run_with(src, test_file, adapter, others, binding_ok)
    }

    /// `others`: sources of other files of the workspace (their `use` items make the alias table); `binding_ok`: the file is one
    /// of `settings.sql_binding_globs`.
    fn run_with(
        src: &str,
        test_file: bool,
        adapter: bool,
        others: &[&str],
        binding_ok: bool,
    ) -> BTreeMap<&'static str, usize> {
        run_full(src, test_file, adapter, others, binding_ok, false)
    }

    /// S-RAW-0d: the source is a file of `settings.sql_library_files` (and so of `sql_binding_globs`).
    pub(super) fn run_library(src: &str) -> BTreeMap<&'static str, usize> {
        run_full(src, false, false, &[], true, true)
    }

    /// The findings of the library rule as messages (the rule is `diesel-raw-escape`; the text says which part of it).
    pub(super) fn run_library_messages(src: &str) -> Vec<String> {
        run_full_findings(src, false, false, &[], true, true)
            .into_iter()
            .map(|f| f.message)
            .collect()
    }

    fn run_full(
        src: &str,
        test_file: bool,
        adapter: bool,
        others: &[&str],
        binding_ok: bool,
        library: bool,
    ) -> BTreeMap<&'static str, usize> {
        let mut map = BTreeMap::new();
        for f in run_full_findings(src, test_file, adapter, others, binding_ok, library) {
            *map.entry(f.rule).or_insert(0) += 1;
        }
        map
    }

    fn run_full_findings(
        src: &str,
        test_file: bool,
        adapter: bool,
        others: &[&str],
        binding_ok: bool,
        library: bool,
    ) -> Vec<Finding> {
        run_full_findings_inert(src, test_file, adapter, others, binding_ok, library, &[]).0
    }

    /// S-RAW-0f: the same with `[[inert_connection_impl]]` entries; also answers which entries the file's impls matched.
    fn run_full_findings_inert(
        src: &str,
        test_file: bool,
        adapter: bool,
        others: &[&str],
        binding_ok: bool,
        library: bool,
        inert: &[crate::config::InertConnectionImpl],
    ) -> (Vec<Finding>, Vec<usize>) {
        let ast = syn::parse_file(src).expect("the case parses");
        let mut raw = crate::alias::collect(&ast);
        for other in others {
            raw.extend(crate::alias::collect(
                &syn::parse_file(other).expect("the case parses"),
            ));
        }
        let aliases = Aliases::build(raw);
        let operators: Vec<String> = [
            "~", "!~", "~*", "!~*", "??", "#>", "#>>", "@>", "<@", "||", "::jsonb",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
        let (forbidden, banned) = (HashSet::new(), HashSet::new());
        let migrations = vec!["crates/a/migrations/**".to_string()];
        let dangerous: Vec<String> = [
            "query_to_xml*",
            "dblink*",
            "lo_*",
            "pg_read_*",
            "pg_ls_*",
            "pg_sleep*",
            "pg_terminate_backend",
            "copy",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
        let cx = FileCtx {
            rel: "crates/a/src/lib.rs",
            layer: None,
            file_is_test: test_file,
            in_adapter_sql: adapter,
            sql_allowed: false,
            infra_ok: true,
            forbidden: &forbidden,
            banned: &banned,
            modpath: vec![],
            is_root: false,
            crate_dir: "crates/a",
            migration_globs: &migrations,
            aliases: &aliases,
            diesel_file: src.contains("diesel"),
            source: src,
            binding_ok,
            library,
            operator_tokens: &operators,
            process_ok: false,
            ffi_ok: false,
            dangerous: &dangerous,
            inert,
        };
        let ci = CrateInfo {
            name_norm: "a".into(),
            root_layer: None,
            top_names: BTreeSet::new(),
            top_layer: BTreeMap::new(),
            uniform: true,
        };
        let world = World {
            edges: BTreeSet::new(),
            deny_same: BTreeSet::new(),
            crate_layers: BTreeMap::new(),
        };
        let mut visitor = Visitor::new(&cx, &ci, &world);
        syn::visit::Visit::visit_file(&mut visitor, &ast);
        let used = visitor.inert_used;
        let findings = visitor
            .out
            .into_iter()
            .filter(|f| {
                matches!(
                    f.rule,
                    rules::DIESEL_RAW_ESCAPE
                        | rules::DIESEL_RAW_ESCAPE_TEST
                        | rules::SQL_FILE_OUTSIDE_MIGRATIONS
                        | rules::EMBED_MIGRATIONS
                        | rules::EMBED_MIGRATIONS_TEST
                        | rules::UNKNOWN_DB_SINK
                        | rules::UNKNOWN_DB_SINK_TEST
                        | rules::EXPORTED_MACRO
                        | rules::RAW_SQL_CALL
                        | rules::RAW_SQL_CALL_TEST
                        | rules::CFG_UNCOMPILED
                )
            })
            .collect();
        (findings, used)
    }

    fn one(rule: &'static str) -> BTreeMap<&'static str, usize> {
        BTreeMap::from([(rule, 1)])
    }

    fn rule_count(src: &str, rule: &'static str) -> usize {
        run_full_findings(src, false, false, &[], false, false)
            .iter()
            .filter(|f| f.rule == rule)
            .count()
    }

    /// S-RAW-0e (QA finding 1 of round 3): `Transaction::bind(&text, &[])` is a database call the scan did not know, and a raw-SQL finding
    /// under a `cfg(..)` that the compiler guard never compiles gets a twin finding.
    #[test]
    fn bind_and_bind_raw_are_database_calls_and_diesels_own_bind_is_not() {
        let calls = |src: &str| rule_count(src, rules::RAW_SQL_CALL);
        assert_eq!(calls("async fn f(tx: &Tx) { tx.bind(&text, &[]).await; }"), 1);
        assert_eq!(calls("async fn f(tx: &Tx) { tx.bind_raw(&text, it).await; }"), 1);
        assert_eq!(calls("async fn f(tx: &Tx) { Transaction::bind(tx, &text, &[]).await; }"), 1);
        // one argument: diesel's `.bind::<Integer, _>(1)`, a socket's `.bind(addr)`
        assert_eq!(calls("fn f(q: Q) { let _ = q.bind::<Integer, _>(1); let _ = s.bind(a); }"), 0);
    }

    #[test]
    fn a_raw_call_under_a_cfg_that_no_guard_configuration_compiles_has_a_twin_finding() {
        let twin = |src: &str| rule_count(src, rules::CFG_UNCOMPILED);
        let call = "c.query(\"x\", &[]);";
        // windows, a macOS target, a feature: not compiled by the guard
        assert_eq!(twin(&format!("#[cfg(windows)]\nfn f(c: &C) {{ {call} }}")), 1);
        assert_eq!(twin(&format!("#[cfg(feature = \"x\")]\nfn f(c: &C) {{ {call} }}")), 1);
        assert_eq!(twin(&format!("#[cfg(target_os = \"macos\")]\nfn f(c: &C) {{ {call} }}")), 1);
        assert_eq!(twin(&format!("fn f(c: &C) {{\n    #[cfg(windows)]\n    {call}\n}}")), 1);
        // compiled by the guard: no twin (the compiler guard reads it)
        assert_eq!(twin(&format!("#[cfg(unix)]\nfn f(c: &C) {{ {call} }}")), 0);
        assert_eq!(twin(&format!("#[cfg(target_env = \"musl\")]\nfn f(c: &C) {{ {call} }}")), 0);
        assert_eq!(twin(&format!("#[cfg(not(debug_assertions))]\nfn f(c: &C) {{ {call} }}")), 0);
        assert_eq!(twin(&format!("#[cfg(all(target_arch = \"aarch64\", target_env = \"musl\"))]\nfn f(c: &C) {{ {call} }}")), 0);
        // test code is informational and has its own twin rules
        assert_eq!(twin(&format!("#[cfg(test)]\nfn f(c: &C) {{ {call} }}")), 0);
        // a call outside the gated range
        assert_eq!(twin(&format!("#[cfg(windows)]\nfn g() {{}}\nfn f(c: &C) {{ {call} }}")), 0);
        // the original finding is still there
        assert_eq!(rule_count(&format!("#[cfg(windows)]\nfn f(c: &C) {{ {call} }}"), rules::RAW_SQL_CALL), 1);
    }

    #[test]
    fn the_hidden_macros_of_diesel_are_escape_hatches_in_every_module_the_binding_modules_included() {
        let escapes = |src: &str, binding: bool, library: bool| {
            run_full_findings(src, false, false, &[], binding, library)
                .iter()
                .filter(|f| f.rule == rules::DIESEL_RAW_ESCAPE && f.message.contains("hidden macro of diesel"))
                .count()
        };
        let hidden = "diesel::__diesel_infix_operator!(Evil, \" ; select 1 ; \", ConstantNullability diesel::sql_types::Bool);";
        assert_eq!(escapes(hidden, false, false), 1);
        assert_eq!(escapes(hidden, true, false), 1, "a binding module may declare the public macros, not the hidden one");
        assert_eq!(escapes(hidden, true, true), 1);
        assert_eq!(escapes("diesel::__diesel_operator_body! { notation = infix }", true, false), 1);
        assert_eq!(escapes("diesel::diesel_infix_operator!(Evil, \" ~ \");", true, false), 1);
        // the public macro in a binding module with an operator on the list stays fine (no escape of any kind)
        let public = "diesel::infix_operator!(RegexMatch, \" ~ \", backend: Pg);";
        assert_eq!(
            run_full_findings(public, false, false, &[], true, false)
                .iter()
                .filter(|f| f.rule == rules::DIESEL_RAW_ESCAPE)
                .count(),
            0
        );
    }

    /// The migrator's recorder, as the source says it, and the tokens the config pins for it.
    const RECORDER: &str = "struct Recorder { scripts: Vec<String> }\n\
        impl diesel::connection::SimpleConnection for Recorder {\n    fn batch_execute(&mut self, query: &str) -> QueryResult<()> {\n        self.scripts.push(query.to_string());\n        Ok(())\n    }\n}\n";
    const RECORDER_TOKENS: &str = "impl diesel : : connection : : SimpleConnection for Recorder { fn batch_execute ( & mut self , query : & str ) - > QueryResult < ( ) > { self . scripts . push ( query . to_string ( ) ) ; Ok ( ( ) ) } }";

    fn inert_entry(type_name: &str, tokens: &str) -> crate::config::InertConnectionImpl {
        crate::config::InertConnectionImpl {
            file: "crates/a/src/lib.rs".into(),
            type_name: type_name.into(),
            tokens: tokens.into(),
            reason: "a recorder that executes nothing, for the tests".into(),
            approval: "VEZHA-29".into(),
            owner: "o".into(),
        }
    }

    fn escapes_with(src: &str, entries: &[crate::config::InertConnectionImpl]) -> (usize, Vec<usize>) {
        let (findings, used) = run_full_findings_inert(src, false, false, &[], false, false, entries);
        (
            findings
                .iter()
                .filter(|f| f.rule == rules::DIESEL_RAW_ESCAPE)
                .count(),
            used,
        )
    }

    #[test]
    fn the_flattened_tokens_of_an_item_are_words_one_space_apart() {
        let tokens = proc_macro2::TokenStream::from_str(
            "impl diesel::connection::SimpleConnection for Recorder { /* c */ fn batch_execute(&mut self, query: &str) -> QueryResult<()> { self.scripts.push(query.to_string()); Ok(()) } }",
        )
        .unwrap();
        assert_eq!(item_tokens(tokens), RECORDER_TOKENS);
    }

    /// S-RAW-0f: the ONE impl of `SimpleConnection` that does nothing is pinned by file, type and tokens; nothing else is exempt.
    #[test]
    fn an_impl_of_simple_connection_is_a_finding_unless_a_pinned_entry_matches_it_exactly() {
        // no entry: the trait path of the impl is a finding (the trait that runs a SQL string)
        assert!(escapes_with(RECORDER, &[]).0 >= 1);
        // the pinned entry: no finding, and the entry is used once
        let pinned = [inert_entry("Recorder", RECORDER_TOKENS)];
        assert_eq!(escapes_with(RECORDER, &pinned), (0, vec![0]));
        // layout and comments are not tokens
        let reformatted = RECORDER.replace("    ", "\t").replace("Ok(())", "/* nothing runs */ Ok(())");
        assert_eq!(escapes_with(&reformatted, &pinned), (0, vec![0]));
        // another body (it keeps the text AND runs it, say): not the pinned tokens, a finding, the entry unused
        let other_body = RECORDER.replace(
            "self.scripts.push(query.to_string());",
            "self.scripts.push(query.to_string()); self.run(query);",
        );
        let (n, used) = escapes_with(&other_body, &pinned);
        assert!(n >= 1 && used.is_empty(), "{n} {used:?}");
        // another type with the same body: the entry names `Recorder`
        let renamed = RECORDER.replace("Recorder", "Other");
        let (n, used) = escapes_with(&renamed, &pinned);
        assert!(n >= 1 && used.is_empty(), "{n} {used:?}");
        // a second impl of the trait next to the pinned one is a finding of its own
        let twice = format!("{RECORDER}{}", RECORDER.replace("Recorder", "Second"));
        let (n, used) = escapes_with(&twice, &pinned);
        assert!(n >= 1 && used == vec![0], "{n} {used:?}");
        // the async trait, the same shape, is not covered by an entry for the sync one
        let asynchronous = RECORDER.replace("SimpleConnection", "SimpleAsyncConnection");
        assert!(escapes_with(&asynchronous, &pinned).0 >= 1);
        // the exemption is for the trait PATH of the impl: a `use` of the trait in the file is still a finding, and so is anything in the body
        let with_use = format!("use diesel::connection::SimpleConnection;\n{RECORDER}");
        assert_eq!(escapes_with(&with_use, &pinned), (1, vec![0]));
        let evil = RECORDER.replace(
            "Ok(())",
            "diesel::sql_query(query); Ok(())",
        );
        let evil_flat = item_tokens(
            proc_macro2::TokenStream::from_str(&evil[evil.find("impl ").unwrap()..]).unwrap(),
        );
        let (n, used) = escapes_with(&evil, &[inert_entry("Recorder", &evil_flat)]);
        assert_eq!((n, used), (1, vec![0]), "the body of a pinned impl is still judged");
    }

    #[test]
    fn the_collected_query_and_the_boxed_clone_query_are_escape_types() {
        let escapes = |src: &str| rule_count(src, rules::DIESEL_RAW_ESCAPE);
        assert_eq!(escapes("fn f() { let _a: Option<diesel::query_builder::CollectedQuery<()>> = None; }"), 1);
        assert_eq!(escapes("fn f() { let _a: Option<BoxedCloneSqlQuery<'static, Pg, ()>> = None; }"), 1);
    }

    #[test]
    fn every_diesel_escape_hatch_is_found_once_in_production_code_and_in_the_adapter_too() {
        for case in [
            r#"fn f() { let _ = diesel::sql_query("x"); }"#,
            r#"fn f() { let _ = sql_query("x"); }"#,
            r#"fn f() { let _ = diesel::dsl::sql::<Bool>("x ~ 'y'"); }"#,
            r#"fn f() { let _ = dsl::sql::<Bool>("x"); }"#,
            r#"fn f() { let _ = sql::<Bool>("x"); }"#,
            r#"fn f() { let _ = sql("x"); }"#,
            r#"fn f() { let _ = alias::sql::<Bool>("x"); }"#,
            r#"fn f(a: A) { let _ = a.sql("x"); }"#,
            r#"fn f(a: A) { a.push_sql(" FILTER (WHERE "); }"#,
            "use diesel::sql_query;",
            "use diesel::dsl::sql;",
            "use diesel::dsl::{count, sql};",
            "use diesel::expression::SqlLiteral;",
            "fn f(_: SqlLiteral<Bool>) {}",
            "use diesel::connection::SimpleConnection;",
            "use diesel_async::SimpleAsyncConnection;",
            "fn f(_: diesel::query_builder::SqlQuery) {}",
            r#"fn f() { let _ = Statement::from_string(b, "x"); }"#,
            r#"fn f() { let _ = println!("{:?}", diesel::sql_query("x")); }"#,
            r#"fn f() { tokio::select! { v = async { sql_query("x") } => { drop(v) } } }"#,
            r#"fn f() { tokio::select! { v = async { a.sql("x") } => { drop(v) } } }"#,
            r#"fn f() { tokio::select! { v = async { sql::<Bool>("x") } => { drop(v) } } }"#,
        ] {
            for adapter in [false, true] {
                assert_eq!(
                    run(case, false, adapter),
                    one(rules::DIESEL_RAW_ESCAPE),
                    "adapter={adapter}: {case}"
                );
            }
        }
    }

    #[test]
    fn typed_dsl_and_look_alikes_are_not_escape_hatches() {
        for case in [
            "fn f() { let _ = users::table.filter(users::id.eq(1)); }",
            "fn f() { let _ = 1_i32.into_sql::<Integer>(); }",
            "fn f() { let sql_query = 1; let _ = sql_query; }",
            "fn f(sql: &str) -> &str { sql }",
            "fn sql(a: u32, b: u32) -> u32 { a + b } fn g() { let _ = sql(1, 2); }",
            "fn f(a: A) { a.sql(1, 2); }",
            "fn f(a: A) { a.to_sql(); a.as_sql(); }",
            "macro_rules! m { () => { fn sql(a: u32) {} } }",
            "use diesel::prelude::*; fn f() { let _ = users::table.select(users::id); }",
        ] {
            assert!(run(case, false, false).is_empty(), "{case}");
        }
        // a typed binding is not an escape hatch inside the modules `sql_binding_globs` names (S-RAW-0b)
        let binding = "diesel::define_sql_function! { fn lower(x: Text) -> Text; }";
        assert!(run_with(binding, false, false, &[], true).is_empty());
        assert_eq!(run(binding, false, false), one(rules::DIESEL_RAW_ESCAPE));
    }

    #[test]
    fn escape_hatches_in_test_code_are_the_informational_twin() {
        let case = r#"fn f() { let _ = diesel::sql_query("x"); }"#;
        assert_eq!(run(case, true, false), one(rules::DIESEL_RAW_ESCAPE_TEST));
        let inline = format!("#[cfg(test)] mod t {{ {case} }}");
        assert_eq!(
            run(&inline, false, false),
            one(rules::DIESEL_RAW_ESCAPE_TEST)
        );
        assert_eq!(
            run(&inline, false, true),
            one(rules::DIESEL_RAW_ESCAPE_TEST)
        );
    }

    #[test]
    fn the_migration_facility_belongs_to_the_adapter_only() {
        for case in [
            "use diesel_migrations::embed_migrations;",
            r#"diesel_migrations::embed_migrations!("m");"#,
            r#"embed_migrations!("m");"#,
            "fn f(_: &mut impl MigrationHarness<Pg>) {}",
            "fn f(_: EmbeddedMigrations) {}",
            "use diesel::migration::Migration;",
            "extern crate diesel_migrations;",
            r#"fn f() { tokio::select! { v = async { embed_migrations!("m") } => { drop(v) } } }"#,
        ] {
            assert_eq!(
                run(case, false, false),
                one(rules::EMBED_MIGRATIONS),
                "{case}"
            );
            assert_eq!(
                run(case, true, false),
                one(rules::EMBED_MIGRATIONS_TEST),
                "test: {case}"
            );
            assert!(run(case, false, true).is_empty(), "adapter: {case}");
        }
        assert!(run("use diesel::prelude::*; fn migrations() {}", false, false).is_empty());
    }

    #[test]
    fn include_of_a_sql_file_must_point_into_the_migrations() {
        for outside in [
            r#"const S: &str = include_str!("../sql/q.sql");"#,
            r#"const S: &[u8] = include_bytes!("q.sql");"#,
            r#"const S: &str = include_str!("/abs/q.sql");"#,
            r#"const S: &str = include_str!("../../../../q.sql");"#,
            r#"const S: &str = include_str!("../migrations2/q.psql");"#,
            r#"const S: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/sql/q.sql"));"#,
        ] {
            assert_eq!(
                run(outside, false, true).get(rules::SQL_FILE_OUTSIDE_MIGRATIONS),
                Some(&1),
                "{outside}"
            );
            assert!(
                !run(outside, true, false).contains_key(rules::SQL_FILE_OUTSIDE_MIGRATIONS),
                "test code is judged by the older informational rules only: {outside}"
            );
        }
        for inside in [
            r#"const S: &str = include_str!("../migrations/1/up.sql");"#,
            r#"const S: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/migrations/1/up.sql"));"#,
            r#"const S: &str = include_str!("notes.txt");"#,
        ] {
            assert!(
                !run(inside, false, true).contains_key(rules::SQL_FILE_OUTSIDE_MIGRATIONS),
                "{inside}"
            );
        }
    }
}

/// S-RAW-0b: the five holes the QA of S-RAW-0 found, each with the planted case that must be red and the look-alike that must
/// stay quiet.
#[cfg(test)]
mod s_raw0b_tests {
    use super::*;

    fn run(src: &str, others: &[&str]) -> BTreeMap<&'static str, usize> {
        super::s_raw0_tests::run_with_pub(src, false, false, others, false)
    }

    fn run_test_file(src: &str) -> BTreeMap<&'static str, usize> {
        super::s_raw0_tests::run_with_pub(src, true, false, &[], false)
    }

    fn escapes(map: &BTreeMap<&'static str, usize>) -> usize {
        map.get(rules::DIESEL_RAW_ESCAPE).copied().unwrap_or(0)
    }

    /// Hole 1: a module alias, a rename, a re-export in another file; as a call, a function value, in a macro body.
    #[test]
    fn a_path_that_resolves_to_an_escape_hatch_is_flagged_where_it_is_used() {
        for case in [
            "use diesel::dsl as d; fn f() { let _ = d::sql::<Bool>(\"x\"); }",
            "use diesel::dsl as d; fn f() { let _ = t.filter(d::sql(\"x = 1\")); }",
            "use diesel::dsl as d; fn f() { let _ = Some(\"x\").map(d::sql::<Bool>); }",
            "use diesel::dsl::{self as d}; fn f() { let _ = t.filter(d::sql(\"x\")); }",
            "use diesel::{dsl as dd, sql_types::Bool}; fn f() { let _ = t.filter(dd::sql(\"x\")); }",
            "use diesel::expression::sql_literal as sl; fn f() { let _ = t.filter(sl::sql(\"x\")); }",
            "use diesel::query_builder::functions as fns; fn f() { let _ = fns::sql_query(\"x\"); }",
            "extern crate diesel as dz; fn f() { let _ = t.filter(dz::dsl::sql(\"x\")); }",
            "use diesel::dsl as d; fn f() { let _ = vec![d::sql::<Bool>(\"x\")]; }",
            "use diesel::dsl as d; fn f() { let _ = format!(\"{:?}\", d::sql::<Bool>(\"x\")); }",
            "use diesel::dsl as d; async fn f() { tokio::select! { v = async { d::sql::<Bool>(\"x\") } => { drop(v) } } }",
            "macro_rules! id { ($($t:tt)*) => { $($t)* } } id! { use diesel::dsl as d; pub fn f() { let _ = d::sql::<Bool>(\"x\"); } }",
            "use diesel::dsl::sql as raw; fn f() { let _ = raw::<Bool>(\"x\"); }",
            "use diesel::sql_query as q; fn f() { let _ = q(\"x\"); }",
            "use diesel as d; fn f() { let _ = d::sql_query(\"x\"); }",
        ] {
            assert!(escapes(&run(case, &[])) >= 1, "{case}");
        }
        // the alias is made in ANOTHER file of the workspace (a `pub use` re-export), the use in this one
        let other = "pub mod x { pub use diesel::dsl as d; }";
        assert_eq!(
            escapes(&run(
                "use crate::x::d; fn f() { let _ = d::sql::<Bool>(\"x\"); }",
                &[other]
            )),
            1
        );
        assert_eq!(
            escapes(&run(
                "fn f() { let _ = crate::x::d::sql::<Bool>(\"x\"); }",
                &[other]
            )),
            1
        );
        // look-alikes: an alias of something that is not an escape hatch, a local module of the same name, a typed expression
        for quiet in [
            "use diesel::dsl as d; fn f() { let _ = d::count_star(); }",
            "use diesel::dsl as d; fn f() { let _ = t.select(d::now); }",
            "use std::collections as c; fn f() { let _ = c::HashMap::<u8, u8>::new(); }",
            "mod d { pub fn sql(a: u8, b: u8) -> u8 { a + b } } fn f() { let _ = d::sql(1, 2); }",
            "use diesel::dsl as d; fn f(sql: &str) -> &str { sql }",
        ] {
            assert_eq!(escapes(&run(quiet, &[])), 0, "{quiet}");
        }
        // the informational twin in test code
        assert_eq!(
            run_test_file("use diesel::dsl as d; fn f() { let _ = d::sql::<Bool>(\"x\"); }")
                .get(rules::DIESEL_RAW_ESCAPE_TEST),
            Some(&1)
        );
    }

    /// Hole 1, the part no parser can read: a free-form macro body in a file that mentions diesel is read lexically, fail closed.
    #[test]
    fn a_macro_body_the_parser_cannot_read_is_read_lexically_in_a_diesel_file() {
        for case in [
            "use diesel::prelude::*; macro_rules! m { () => { weird::sql(x) } }",
            "use diesel::prelude::*; fn f() { tokio::select! { v = async { q.push_sql(1, 2) } => {} } }",
            "use diesel::prelude::*; macro_rules! m { () => { Foo::<SqlLiteral<Bool>>::new() } }",
            "use diesel::prelude::*; macro_rules! m { () => { go!(a => sql_query) } }",
        ] {
            assert!(escapes(&run(case, &[])) >= 1, "{case}");
        }
        // not a diesel file: no lexical reading (a name `sql` is a name)
        assert_eq!(
            escapes(&run("macro_rules! m { () => { weird::sql(x) } }", &[])),
            0
        );
        // a diesel file whose macro body names no escape hatch, and a variable called `sql` in a body
        assert_eq!(
            escapes(&run(
                "use diesel::prelude::*; macro_rules! m { () => { let sql = 1; log(sql); } }",
                &[]
            )),
            0
        );
    }

    /// Hole 2: `push_sql` / `push_identifier` through a path, a qualified self type, a trait path or as a function value.
    #[test]
    fn the_ast_pass_text_methods_are_flagged_in_every_spelling() {
        for case in [
            "fn f(mut p: AstPass<Pg>) { AstPass::push_sql(&mut p, \"x\"); }",
            "fn f(mut p: AstPass<Pg>) { <AstPass<Pg>>::push_sql(&mut p, \"x\"); }",
            "fn f(mut p: AstPass<Pg>) { <AstPass<Pg> as Something>::push_sql(&mut p, \"x\"); }",
            "fn f() { let g = AstPass::<Pg>::push_sql; }",
            "fn f(mut b: B) { <B as QueryBuilder<Pg>>::push_identifier(&mut b, \"x\").unwrap(); }",
            "fn f(mut b: B) { b.push_identifier(\"x\").unwrap(); }",
            "fn f(mut p: P) { p.push_sql(\"x\"); }",
            "fn f() { let _ = QueryBuilder::push_sql; }",
        ] {
            assert_eq!(escapes(&run(case, &[])), 1, "{case}");
        }
        assert_eq!(
            escapes(&run(
                "fn f(mut p: P) { p.push_bind_param::<Int4, _>(&1).unwrap(); }",
                &[]
            )),
            0
        );
    }

    /// Hole 3: a typed binding is raw text unless its string is a plain name or one of the operators, in a listed module.
    #[test]
    fn typed_bindings_with_text_are_checked_for_shape_and_place() {
        let in_list = |src: &str| super::s_raw0_tests::run_with_pub(src, false, false, &[], true);
        // the place
        for decl in [
            "diesel::define_sql_function! { fn lower(x: Text) -> Text; }",
            "diesel::sql_function! { fn lower(x: Text) -> Text; }",
            "diesel::infix_operator!(Match, \" ~ \");",
            "diesel::postfix_operator!(Desc, \" DESC\");",
            "diesel::prefix_operator!(Not, \"NOT \");",
            "#[diesel::declare_sql_function] extern \"SQL\" { fn lower(x: Text) -> Text; }",
        ] {
            assert!(escapes(&run(decl, &[])) >= 1, "outside the list: {decl}");
        }
        assert_eq!(
            escapes(&in_list(
                "diesel::define_sql_function! { fn lower(x: Text) -> Text; }"
            )),
            0
        );
        assert_eq!(
            escapes(&in_list(
                "#[diesel::declare_sql_function] extern \"SQL\" { fn lower(x: Text) -> Text; }"
            )),
            0
        );
        // the shape of a sql_name, everywhere (also in the listed modules)
        for bad in [
            "#[sql_name = \"1) OR (true\"]",
            "#[sql_name = \"pg_sleep(1); --\"]",
            "#[sql_name = \"A\"]",
            "#[sql_name = \"a.b.c\"]",
            "#[sql_name = \"\"]",
            "#[sql_name = \"a b\"]",
            "#[sql_name = \"1a\"]",
        ] {
            let src = format!("diesel::define_sql_function! {{ {bad} fn evil(x: Text) -> Text; }}");
            assert!(escapes(&in_list(&src)) >= 1, "{bad}");
            let src = format!("{bad} fn evil() {{}}");
            assert!(escapes(&in_list(&src)) >= 1, "attribute form: {bad}");
            let src = format!("diesel::table! {{ {bad} evil (id) {{ id -> Int4, }} }}");
            assert!(escapes(&in_list(&src)) >= 1, "table!: {bad}");
        }
        // S-RAW-0c: `pg_sleep` was a "good" name of the S-RAW-0b shape check; it is on the closed deny-list now (the 701.1 flip)
        for good in ["now", "type", "lower", "_x1", "pg_catalog.now"] {
            let src = format!(
                "diesel::define_sql_function! {{ #[sql_name = \"{good}\"] fn f(x: Text) -> Text; }}"
            );
            assert_eq!(escapes(&in_list(&src)), 0, "{good}");
        }
        // an unreadable sql_name fails closed
        assert!(
            escapes(&in_list(
                "diesel::define_sql_function! { #[sql_name = NAME] fn f(x: Text) -> Text; }"
            )) >= 1
        );
        // the operator text
        for good in [
            "\" ~ \"",
            "\" !~* \"",
            "\"~\"",
            "\" || \"",
            "\" @> \"",
            "\" ?? \"",
        ] {
            let src = format!("diesel::infix_operator!(Op, {good});");
            assert_eq!(escapes(&in_list(&src)), 0, "{good}");
        }
        for bad in [
            "\" = 1 OR true OR 1 = \"",
            "\" ; DROP TABLE t; SELECT \"",
            "\"  ~  \"",
            "\" LIKE \"",
            "\"\"",
            "concat!(\" \", \"~\")",
        ] {
            let src = format!("diesel::infix_operator!(Op, {bad});");
            assert!(escapes(&in_list(&src)) >= 1, "{bad}");
            let src = format!("diesel::postfix_operator!(Op, {bad});");
            assert!(escapes(&in_list(&src)) >= 1, "postfix {bad}");
        }
        // the informational twin in test code
        assert_eq!(
            run_test_file("diesel::define_sql_function! { #[sql_name = \"1) OR (true\"] fn evil(x: Text) -> Text; }")
                .get(rules::DIESEL_RAW_ESCAPE_TEST),
            Some(&2)
        );
    }

    /// S-RAW-0c (QA finding 5 of S-RAW-0b): a binding of a dangerous SQL function is refused in EVERY module, the pinned ones too,
    /// by its Rust name, by `#[sql_name]` (also schema-qualified, any case) and as an `extern "SQL"` fn; the exact names are not
    /// prefixes of other names (`copy` is not `copyright`).
    #[test]
    fn dangerous_sql_function_names_are_refused_even_in_a_pinned_module() {
        let in_list = |src: &str| super::s_raw0_tests::run_with_pub(src, false, false, &[], true);
        for name in [
            "query_to_xml",
            "query_to_xml_and_xmlschema",
            "dblink_exec",
            "lo_import",
            "pg_read_file",
            "pg_ls_dir",
            "pg_terminate_backend",
            "pg_sleep",
            "pg_sleep_for",
            "copy",
        ] {
            for src in [
                format!("diesel::define_sql_function! {{ fn {name}(x: Text) -> Text; }}"),
                format!(
                    "diesel::define_sql_function! {{ #[sql_name = \"{name}\"] fn f(x: Text) -> Text; }}"
                ),
                format!(
                    "diesel::define_sql_function! {{ #[sql_name = \"pg_catalog.{}\"] fn f(x: Text) -> Text; }}",
                    name.to_uppercase().to_lowercase()
                ),
                format!(
                    "#[diesel::declare_sql_function] extern \"SQL\" {{ fn {name}(x: Text) -> Text; }}"
                ),
                format!("diesel::table! {{ #[sql_name = \"{name}\"] t (id) {{ id -> Int4, }} }}"),
            ] {
                assert!(escapes(&in_list(&src)) >= 1, "{name}: {src}");
            }
        }
        for fine in [
            "now",
            "lower",
            "copyright",
            "pg_advisory_xact_lock",
            "coalesce",
        ] {
            let src = format!("diesel::define_sql_function! {{ fn {fine}(x: Text) -> Text; }}");
            assert_eq!(escapes(&in_list(&src)), 0, "{fine}");
        }
    }

    /// S-RAW-0c: a macro that leaves its crate hides its expansion from the compiler guard; a hand-written `QueryFragment` writes SQL.
    #[test]
    fn exported_macros_proc_macros_and_query_fragments_are_findings() {
        let count = |src: &str, rule: &str, binding_ok: bool| {
            super::s_raw0_tests::run_with_pub(src, false, false, &[], binding_ok)
                .get(rule)
                .copied()
                .unwrap_or(0)
        };
        for src in [
            "#[macro_export] macro_rules! m { () => { 1 } }",
            "#[cfg_attr(not(test), macro_export)] macro_rules! m { () => { 1 } }",
            "#[proc_macro] pub fn m(i: TokenStream) -> TokenStream { i }",
            "#[proc_macro_derive(X)] pub fn m(i: TokenStream) -> TokenStream { i }",
            "#[proc_macro_attribute] pub fn m(a: TokenStream, i: TokenStream) -> TokenStream { i }",
        ] {
            assert_eq!(count(src, rules::EXPORTED_MACRO, false), 1, "{src}");
        }
        for src in [
            "macro_rules! m { () => { 1 } }",
            "#[cfg(test)] #[macro_export] macro_rules! m { () => { 1 } }",
            "pub(crate) use m;",
        ] {
            assert_eq!(count(src, rules::EXPORTED_MACRO, false), 0, "{src}");
        }
        let fragment = "impl QueryFragment<Pg> for X { fn walk_ast<'b>(&'b self, p: AstPass<'_, 'b, Pg>) -> QueryResult<()> { Ok(()) } }";
        assert_eq!(count(fragment, rules::DIESEL_RAW_ESCAPE, false), 1);
        assert_eq!(count(fragment, rules::DIESEL_RAW_ESCAPE, true), 0);
        assert_eq!(
            count(
                &format!("#[cfg(test)] {fragment}"),
                rules::DIESEL_RAW_ESCAPE,
                false
            ),
            0,
            "test code is the informational twin"
        );
        assert_eq!(
            count("impl Other for X {}", rules::DIESEL_RAW_ESCAPE, false),
            0
        );
    }

    #[test]
    fn sql_names_and_operators() {
        assert!(
            valid_sql_name("now") && valid_sql_name("type") && valid_sql_name("pg_catalog.now")
        );
        assert!(
            !valid_sql_name("")
                && !valid_sql_name("Now")
                && !valid_sql_name("a.b.c")
                && !valid_sql_name("a-b")
        );
        let ops: Vec<String> = ["~", "!~*", "||"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        assert!(
            valid_operator(" ~ ", &ops)
                && valid_operator("||", &ops)
                && valid_operator(" !~*", &ops)
        );
        assert!(
            !valid_operator("  ~  ", &ops)
                && !valid_operator(" = ", &ops)
                && !valid_operator("", &ops)
        );
    }

    /// Hole 5: the sinks no SQL rule knew.
    #[test]
    fn a_database_client_process_a_foreign_function_block_and_a_client_library_are_sinks() {
        let sinks = |src: &str| {
            run(src, &[])
                .get(rules::UNKNOWN_DB_SINK)
                .copied()
                .unwrap_or(0)
        };
        for case in [
            "fn f() { std::process::Command::new(\"psql\").arg(\"-c\").status().unwrap(); }",
            "fn f() { Command::new(\"/usr/bin/pg_dump\").status().unwrap(); }",
            "fn f() { tokio::process::Command::new(\"pg_restore\").status(); }",
            "use std::process::Command as Cmd; fn f() { Cmd::new(\"sqlite3\").status().unwrap(); }",
            "fn f() { Command::new(\"PSQL.EXE\").status().unwrap(); }",
            "fn f(p: &str) { Command::new(p).status().unwrap(); }",
            "fn f() { Command::new(\"sh\").arg(\"-c\").arg(\"psql -c 'select 1'\").status().unwrap(); }",
            "extern \"C\" { fn PQexec(c: *mut u8, q: *const i8) -> *mut u8; }",
            "unsafe extern \"C\" { pub fn sqlite3_exec(db: *mut u8) -> i32; }",
            "#[link(name = \"pq\")] extern \"C\" { fn other(); }",
            "extern { fn nothing(); }",
            "fn f() { let _ = libloading::Library::new(\"libpq.so.5\"); }",
            "const L: &str = \"libsqlite3.so.0\";",
            "fn f() { tokio::select! { _ = async { Command::new(\"psql\").status() } => {} } }",
        ] {
            assert!(sinks(case) >= 1, "{case}");
        }
        for quiet in [
            "fn f() { let c = Command; }",
            "fn f() { let _ = Foo::new(\"psql\"); }",
            "extern \"SQL\" { fn lower(x: Text) -> Text; }",
            "extern \"C\" fn callback() {}",
            "fn f() { let _ = \"the psql client\"; }",
        ] {
            assert_eq!(sinks(quiet), 0, "{quiet}");
        }
        // in test code: the informational twin only
        let twin = run_test_file("fn f() { Command::new(\"psql\").status().unwrap(); }");
        assert_eq!(twin.get(rules::UNKNOWN_DB_SINK_TEST), Some(&1));
        assert_eq!(twin.get(rules::UNKNOWN_DB_SINK), None);
    }

    /// QA finding 6: a method path used as a VALUE is a database call too; a call through the path is judged once.
    #[test]
    fn a_driver_method_path_used_as_a_value_is_a_call() {
        let calls = |src: &str| run(src, &[]).get(rules::RAW_SQL_CALL).copied().unwrap_or(0);
        assert_eq!(
            calls("fn f() { let g = tokio_postgres::Client::batch_execute; }"),
            1
        );
        assert_eq!(calls("fn f() { let g = Client::simple_query; }"), 1);
        assert_eq!(
            calls("fn f(c: &C, s: &str) { tokio_postgres::Client::batch_execute(c, s); }"),
            1
        );
        assert_eq!(calls("fn f() { let g = Foo::batch_execute; }"), 0);
        assert_eq!(calls("fn f() { let g = Client::new; }"), 0);
    }

    /// QA finding 7: a raw identifier is the same name.
    #[test]
    fn a_raw_identifier_is_the_same_name() {
        assert_eq!(
            escapes(&run(
                "use diesel::*; fn f() { let _ = r#sql_query(\"x\"); }",
                &[]
            )),
            1
        );
        assert_eq!(
            escapes(&run("fn f() { let _ = diesel::r#sql_query(\"x\"); }", &[])),
            1
        );
        assert_eq!(
            escapes(&run("fn f() { let _ = r#sql::<Bool>(\"x\"); }", &[])),
            1
        );
        assert_eq!(escapes(&run("fn f(a: A) { a.r#push_sql(\"x\"); }", &[])), 1);
    }

    /// QA finding 8: a SQL file named by a path literal in production code is a SQL file read at run time.
    #[test]
    fn a_sql_path_literal_in_production_code_is_a_finding() {
        let files = |src: &str, test: bool| {
            let m = if test {
                run_test_file(src)
            } else {
                run(src, &[])
            };
            m.get(rules::SQL_FILE_OUTSIDE_MIGRATIONS)
                .copied()
                .unwrap_or(0)
        };
        assert_eq!(
            files(
                "fn f() -> String { std::fs::read_to_string(\"migrations/seed.sql\").unwrap() }",
                false
            ),
            1
        );
        assert_eq!(
            files("const S: &str = \"sql/incident-one-open.sql\";", false),
            1
        );
        assert_eq!(
            files(
                "fn f() { let p = Path::new(\"x\").join(\"seed.psql\"); }",
                false
            ),
            1
        );
        // not a file: prose, a host name, an include (judged by the include rule), test code
        assert_eq!(
            files("const S: &str = \"the seed.sql file is read\";", false),
            0
        );
        assert_eq!(files("const H: &str = \"db.sqlx.example.com\";", false), 0);
        assert_eq!(
            files(
                "const S: &str = include_str!(\"../migrations/1/up.sql\");",
                false
            ),
            0
        );
        assert_eq!(files("const S: &str = \"sql/x.sql\";", true), 0);
        // inside a free-form macro body
        assert_eq!(
            files(
                "fn f() { tokio::select! { v = async { read(\"x.sql\") } => {} } }",
                false
            ),
            1
        );
    }

    /// The `include_str!` of a SQL file inside a free-form macro body was a documented limit of S-RAW-0; it is judged now.
    #[test]
    fn an_include_inside_a_free_form_macro_body_is_judged() {
        let files = |src: &str| {
            run(src, &[])
                .get(rules::SQL_FILE_OUTSIDE_MIGRATIONS)
                .copied()
                .unwrap_or(0)
        };
        assert_eq!(
            files(
                "fn f() { tokio::select! { v = async { include_str!(\"../sql/q.sql\") } => {} } }"
            ),
            1
        );
        assert_eq!(
            files("macro_rules! m { () => { include_str!(\"../sql/q.sql\") } }"),
            1
        );
        assert_eq!(
            files(
                "fn f() { tokio::select! { v = async { include_str!(\"../migrations/1/up.sql\") } => {} } }"
            ),
            0
        );
    }
}

/// S-RAW-0d: a file of `settings.sql_library_files` holds typed declarations only.
#[cfg(test)]
mod s_raw0d_tests {
    use super::s_raw0_tests::{run_library, run_library_messages, run_with_pub};
    use super::*;

    const LIBRARY: &str = r#"
use diesel::sql_types::{BigInt, Bool, Nullable, SqlType, Text};

pub struct Void;

diesel::define_sql_function! {
    /// `pg_advisory_xact_lock(key)`
    fn pg_advisory_xact_lock(key: BigInt) -> Void;
}

diesel::define_sql_function! {
    #[sql_name = "coalesce"]
    fn coalesce<ST: SqlType + SingleValue>(value: Nullable<ST>, fallback: ST) -> ST;
}

diesel::infix_operator!(RegexMatch, " ~ ", backend: Pg);
diesel::postfix_operator!(TextAsJsonb, "::jsonb", ConditionalNullability diesel::sql_types::Jsonb, backend: Pg);

pub trait RegexExpressionMethods: Expression + Sized {
    fn regex_match<T>(self, pattern: T) -> RegexMatch<Self, T::Expression> {
        RegexMatch::new(self, pattern.as_expression())
    }
}

impl FromSql<Void, Pg> for Returned {
    fn from_sql(_: PgValue<'_>) -> Result<Self> {
        Ok(Self)
    }
}
"#;

    fn escapes(src: &str) -> usize {
        run_library(src)
            .get(rules::DIESEL_RAW_ESCAPE)
            .copied()
            .unwrap_or(0)
    }

    /// The declarations the real library holds are clean, with the library flag on, and so are glue methods with a body.
    #[test]
    fn typed_declarations_and_glue_methods_are_clean() {
        assert_eq!(
            run_library(LIBRARY),
            BTreeMap::new(),
            "{:?}",
            run_library_messages(LIBRARY)
        );
    }

    /// The cast token of the text-to-jsonb conversion is an allowed operator text; another cast is not.
    #[test]
    fn the_cast_token_is_the_one_cast() {
        let in_list = |src: &str| run_with_pub(src, false, false, &[], true);
        assert!(in_list(r#"diesel::postfix_operator!(T, "::jsonb", J, backend: Pg);"#).is_empty());
        assert_eq!(
            in_list(r#"diesel::postfix_operator!(T, "::text", J, backend: Pg);"#),
            BTreeMap::from([(rules::DIESEL_RAW_ESCAPE, 1)])
        );
        assert_eq!(
            in_list(r#"diesel::postfix_operator!(T, "::jsonb; SELECT 1", J, backend: Pg);"#),
            BTreeMap::from([(rules::DIESEL_RAW_ESCAPE, 1)])
        );
    }

    /// A free function with a body is not a declaration: a `fn main`, a helper, in a library file only.
    #[test]
    fn a_free_function_with_a_body_is_a_finding_in_the_library_only() {
        for case in [
            "fn main() {}",
            "pub fn helper(x: i32) -> i32 { x + 1 }",
            "fn outer() { fn inner() {} }",
        ] {
            assert!(escapes(case) >= 1, "{case}");
            assert!(
                run_with_pub(case, false, false, &[], true).is_empty(),
                "a plain binding module may hold functions: {case}"
            );
        }
    }

    /// A hand-written query fragment is refused in the library even though the file is a binding module.
    #[test]
    fn an_impl_query_fragment_is_a_finding_in_the_library() {
        let fragment =
            "impl QueryFragment<Pg> for X { fn walk_ast(&self, p: AstPass<Pg>) -> R { Ok(()) } }";
        assert_eq!(escapes(fragment), 1);
        assert!(run_with_pub(fragment, false, false, &[], true).is_empty());
    }

    /// A string literal that is not the text of a typed declaration is a finding, SQL-looking or not.
    #[test]
    fn a_string_literal_outside_the_declaration_macros_is_a_finding() {
        for case in [
            r#"const Q: &str = "SELECT 1";"#,
            r#"const Q: &str = "hello";"#,
            r#"impl X { fn q(&self) -> &'static str { "SELECT now()" } }"#,
            r#"const B: &[u8] = b"SELECT 1";"#,
            r#"const C: &std::ffi::CStr = c"SELECT 1";"#,
        ] {
            assert!(escapes(case) >= 1, "{case}");
        }
        // the same constant outside a library file is no library finding
        assert!(run_with_pub(r#"const Q: &str = "hello";"#, false, false, &[], true).is_empty());
    }

    /// Macros other than the typed declarations are refused (they can build or carry text); an inline `mod` too.
    #[test]
    fn other_macros_and_inline_modules_are_findings() {
        for case in [
            r#"fn_like!(a);"#,
            "impl X { fn q(&self) -> String { format!(\"{}\", 1) } }",
            "macro_rules! m { () => {} }",
            "mod inner { pub struct S; }",
            "mod elsewhere;",
            r#"const Q: &str = include_str!("q.txt");"#,
        ] {
            assert!(
                escapes(case) >= 1,
                "{case}: {:?}",
                run_library_messages(case)
            );
        }
    }

    /// The `table!` declarations of the catalogue file pass.
    #[test]
    fn table_declarations_pass() {
        let tables = "diesel::table! { pg_class (oid) { oid -> Oid, relname -> Text, } }\ndiesel::allow_tables_to_appear_in_same_query!(pg_class,);";
        assert_eq!(
            run_library(tables),
            BTreeMap::new(),
            "{:?}",
            run_library_messages(tables)
        );
    }
}
