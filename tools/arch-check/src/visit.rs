//! The per-file scan: one syn pass that finds SQL literals and call sites, bypass names, infrastructure
//! literals, forbidden / banned crate paths and layer edges, each tagged production or test.

use crate::sqlshape::is_sql;
use crate::tree::is_test_attrs;
use crate::{Finding, rules};
use proc_macro2::{Delimiter, TokenStream, TokenTree};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{
    BinOp, Expr, ExprBinary, ExprCall, ExprMethodCall, ItemMod, ItemUse, LitStr, Macro, Meta, Path, Token,
    UseTree,
};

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
        | "prepare_typed" | "prepare_typed_cached" => 2,
        "execute"
        | "query_one"
        | "query_all"
        | "execute_unprepared"
        | "batch_execute"
        | "simple_query"
        | "prepare"
        | "prepare_cached"
        | "copy_in"
        | "copy_out" => 1,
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

/// Is this path (an expression, a type or one leaf of a `use`) a raw-string escape hatch of the ORM? Returns its text.
/// The forms: `diesel::sql_query`, `diesel::dsl::sql` / `dsl::sql` / `sql_literal::sql` (also as a `use` leaf, which is
/// what makes the bare `sql_query(..)` / `sql::<T>(..)` calls of the file possible), the type names of [`ESCAPE_TYPES`],
/// and the sea-orm / sea-query raw constructors of the older `orm-escape-hatch` rule (which stops at the adapter's border).
fn escape_path(segs: &[String]) -> Option<String> {
    let n = segs.len();
    let last = segs.last()?.as_str();
    let hit = segs.iter().any(|s| ESCAPE_TYPES.contains(&s.as_str()))
        || (n >= 2 && last == "sql_query")
        || (n >= 2
            && last == "sql"
            && matches!(segs[n - 2].as_str(), "dsl" | "sql_literal" | "diesel"))
        || (norm(&segs[0]) == "sea_query" && n >= 2)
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
}

impl<'a> Visitor<'a> {
    pub fn new(cx: &'a FileCtx<'a>, ci: &'a CrateInfo, world: &'a World) -> Self {
        Visitor {
            cx,
            ci,
            world,
            out: Vec::new(),
            test_depth: 0,
            inline: Vec::new(),
            macros: Vec::new(),
            add_depth: 0,
            concat_sql: 0,
        }
    }

    fn in_test(&self) -> bool {
        self.cx.file_is_test || self.test_depth > 0
    }

    fn push(&mut self, rule: &'static str, line: usize, message: String) {
        self.out.push(Finding {
            rule,
            file: self.cx.rel.to_string(),
            line,
            message,
        });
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
    fn sql_text(&mut self, shown: &str, line: usize, interpolated: bool) {
        if let Some(rule) = self.sql_rule(false) {
            self.push(rule, line, format!("SQL literal: {shown}"));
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
        if self.concat_sql == 0 && is_sql(value) {
            let formatted = self
                .macros
                .last()
                .is_some_and(|m| FORMAT_MACROS.contains(&m.as_str()))
                || self.add_depth > 0;
            self.sql_text(&shown, line, formatted);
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
        if matches!(name, "sql" | "push_sql") && arity == 1 {
            self.escape(&format!(".{name}(..)"), line);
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
        }
        if let Some(what) = migration_path(segs, is_use) {
            self.migration(&what, line);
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

    /// The fallback for a macro body that is not a comma list of expressions (`tokio::select! { .. }`, tracing's
    /// `name = %expr`, `macro_rules!` bodies): walk the token tree and count what a syn visit would have:
    /// string literals, `.call(..)` shapes, `a::b::c` paths, `use` trees and nested macro calls.
    fn scan_tokens(&mut self, tokens: TokenStream) {
        self.scan_tokens_in(tokens, false);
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
                    let mut segs = vec![id.to_string()];
                    let mut j = i + 1;
                    while is_punct(list.get(j), ':')
                        && is_punct(list.get(j + 1), ':')
                        && let Some(TokenTree::Ident(next)) = list.get(j + 2)
                    {
                        segs.push(next.to_string());
                        j += 3;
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
                        let words = || { let mut w = String::new(); token_words(g.stream(), &mut w); w };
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
                        if id == "sql_query" && group.is_some_and(|a| a >= 1)
                            || id == "sql" && (turbofish || group == Some(1))
                        {
                            self.escape(&format!("{id}(..)"), line);
                        }
                        if id == "embed_migrations" && macro_call {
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
                            self.macros.push(segs.last().cloned().unwrap_or_default());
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
                        let name = name.to_string();
                        let words = || { let mut w = String::new(); token_words(g.stream(), &mut w); w };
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
            prefix.push(p.ident.to_string());
            flatten(&p.tree, prefix, out);
            prefix.pop();
        }
        UseTree::Name(n) => {
            let mut v = prefix.clone();
            if n.ident != "self" {
                v.push(n.ident.to_string());
            }
            out.push((v, n.ident.span().start().line));
        }
        UseTree::Rename(r) => {
            let mut v = prefix.clone();
            if r.ident != "self" {
                v.push(r.ident.to_string());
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
        visit_item_fn syn::ItemFn => visit::visit_item_fn,
        visit_item_impl syn::ItemImpl => visit::visit_item_impl,
        visit_item_struct syn::ItemStruct => visit::visit_item_struct,
        visit_item_enum syn::ItemEnum => visit::visit_item_enum,
        visit_item_const syn::ItemConst => visit::visit_item_const,
        visit_item_static syn::ItemStatic => visit::visit_item_static,
        visit_item_trait syn::ItemTrait => visit::visit_item_trait,
        visit_impl_item_fn syn::ImplItemFn => visit::visit_impl_item_fn,
        visit_impl_item_const syn::ImplItemConst => visit::visit_impl_item_const,
        visit_trait_item_fn syn::TraitItemFn => visit::visit_trait_item_fn,
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        let test = is_test_attrs(&node.attrs);
        if test {
            self.test_depth += 1;
        }
        let inline = node.content.is_some();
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
            self.check_path(
                &[node.ident.to_string()],
                node.ident.span().start().line,
                true,
            );
        }
        if test {
            self.test_depth -= 1;
        }
    }

    // Attributes (doc comments, serde, ..) are not code, except `derive(..)` and `cfg_attr(.., derive(..))`:
    // `#[derive(sqlx::FromRow)]` on a domain type is a persistence dependency.
    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        let path = node.path();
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

    fn visit_lit_byte_str(&mut self, node: &'ast syn::LitByteStr) {
        self.literal(
            &String::from_utf8_lossy(&node.value()),
            node.span().start().line,
        );
    }

    fn visit_path(&mut self, node: &'ast Path) {
        if let Some(first) = node.segments.first() {
            let segs: Vec<String> = node.segments.iter().map(|s| s.ident.to_string()).collect();
            self.check_path(&segs, first.ident.span().start().line, false);
        }
        visit::visit_path(self, node);
    }

    fn visit_lit_str(&mut self, node: &'ast LitStr) {
        self.literal(&node.value(), node.span().start().line);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let name = node.method.to_string();
        let words = || { let mut w = String::new(); node.args.iter().for_each(|a| expr_words(a, &mut w)); w };
        if call_matches(&name, node.args.len(), &words) {
            self.call(&name, node.method.span().start().line);
        }
        self.escape_method(&name, node.args.len(), node.method.span().start().line);
        visit::visit_expr_method_call(self, node);
    }

    /// The path form of a method call (UFCS): `Client::execute(&c, sql, &[])`, `<C as GenericClient>::query(c, ..)`:
    /// the receiver is the first argument, so the call needs one argument more than the method form.
    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let Expr::Path(p) = &*node.func
            && (p.path.segments.len() >= 2 || p.qself.is_some())
            && let Some(last) = p.path.segments.last()
        {
            let name = last.ident.to_string();
            let words = || { let mut w = String::new(); node.args.iter().skip(1).for_each(|a| expr_words(a, &mut w)); w };
            if !node.args.is_empty() && call_matches(&name, node.args.len() - 1, &words) {
                self.call(&name, last.ident.span().start().line);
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
            let name = last.ident.to_string();
            let line = last.ident.span().start().line;
            let named_dsl = n >= 2
                && matches!(
                    p.path.segments[n - 2].ident.to_string().as_str(),
                    "dsl" | "sql_literal" | "diesel"
                );
            if n == 1 && name == "sql_query" && !node.args.is_empty()
                || n == 1 && name == "sql" && (turbofish || node.args.len() == 1)
                || n >= 2 && name == "sql" && turbofish && !named_dsl
            {
                self.escape(&format!("{name}(..)"), line);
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
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        let line = node
            .path
            .segments
            .last()
            .map_or(0, |s| s.ident.span().start().line);
        // SQL kept in a .sql file and pulled in at compile time is SQL in this file
        if name == "include_str" || name == "include_bytes" {
            let mut lits = Vec::new();
            Self::string_literals(&node.tokens, &mut lits);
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
                    tokens_have_ident(&node.tokens, "env"),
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
                        self.sql_text(&shown, line, true);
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
        let ast = syn::parse_file(src).expect("the case parses");
        let (forbidden, banned) = (HashSet::new(), HashSet::new());
        let migrations = vec!["crates/a/migrations/**".to_string()];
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
        let mut counts = BTreeMap::new();
        for f in visitor.out {
            if matches!(
                f.rule,
                rules::DIESEL_RAW_ESCAPE
                    | rules::DIESEL_RAW_ESCAPE_TEST
                    | rules::SQL_FILE_OUTSIDE_MIGRATIONS
                    | rules::EMBED_MIGRATIONS
                    | rules::EMBED_MIGRATIONS_TEST
            ) {
                *counts.entry(f.rule).or_insert(0) += 1;
            }
        }
        counts
    }

    fn one(rule: &'static str) -> BTreeMap<&'static str, usize> {
        BTreeMap::from([(rule, 1)])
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
            "diesel::define_sql_function! { fn lower(x: Text) -> Text; }",
            "macro_rules! m { () => { fn sql(a: u32) {} } }",
            "use diesel::prelude::*; fn f() { let _ = users::table.select(users::id); }",
        ] {
            assert!(run(case, false, false).is_empty(), "{case}");
        }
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
