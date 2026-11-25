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
    BinOp, Expr, ExprBinary, ExprMethodCall, ItemMod, ItemUse, LitStr, Macro, Path, Token, UseTree,
};

/// What the walker knows about the crate that holds the file.
pub struct CrateInfo {
    pub name_norm: String,
    pub root_layer: Option<String>,
    pub top_names: BTreeSet<String>,
    /// Layer of each top-level module (None: test or unmapped).
    pub top_layer: BTreeMap<String, Option<String>>,
}

pub struct World {
    pub edges: BTreeSet<(String, String)>,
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
}

pub fn norm(name: &str) -> String {
    name.replace('-', "_")
}

/// Method names that hand a string to the database, with the least number of arguments that makes the call
/// a database call (reqwest's `.query(&[..])` has one).
fn call_min_args(name: &str) -> Option<usize> {
    Some(match name {
        "query" | "query_one" | "query_opt" | "query_raw" | "query_typed" | "query_all"
        | "execute" | "execute_raw" | "prepare_typed" => 2,
        "execute_unprepared" | "batch_execute" | "simple_query" | "prepare" | "copy_in"
        | "copy_out" => 1,
        _ => return None,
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

    fn literal(&mut self, value: &str, line: usize) {
        let shown: String = value
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(60)
            .collect();
        if is_sql(value) {
            if let Some(rule) = self.sql_rule(false) {
                self.push(rule, line, format!("SQL literal: {shown}"));
            }
            let formatted = self
                .macros
                .last()
                .is_some_and(|m| FORMAT_MACROS.contains(&m.as_str()))
                || self.add_depth > 0;
            if formatted && !self.in_test() && !self.cx.sql_allowed {
                self.push(
                    rules::SQL_INTERPOLATED,
                    line,
                    format!("SQL text built by format!/concat/+: {shown}"),
                );
            }
        }
        if self.in_test() || self.cx.infra_ok {
            return;
        }
        // `vezha.v1` is the gRPC / protobuf package name, not a subject.
        let proto_package = value
            .strip_prefix("vezha.v")
            .is_some_and(|rest| rest.chars().next().is_some_and(|c| c.is_ascii_digit()));
        if value.starts_with("vezha.") && !proto_package {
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

    /// One path (an expression or type path, or one leaf of a `use` tree).
    fn check_path(&mut self, segs: &[String], line: usize, is_use: bool) {
        let Some(first) = segs.first() else { return };
        let first_norm = norm(first);
        let multi = segs.len() >= 2 || is_use;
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

    fn top_target(&self, name: &str) -> (String, Option<String>) {
        match self.ci.top_layer.get(name) {
            Some(layer) => (format!("module {name}"), layer.clone()),
            None => ("the crate root".to_string(), self.ci.root_layer.clone()),
        }
    }

    fn check_edge(&mut self, segs: &[String], line: usize) {
        let Some(from) = self.cx.layer else { return };
        let target: Option<(String, Option<String>)> = match segs[0].as_str() {
            "crate" => segs.get(1).map(|name| {
                if self.ci.top_names.contains(name) {
                    self.top_target(name)
                } else {
                    ("the crate root".into(), self.ci.root_layer.clone())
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
                        _ => Some(("the crate root".into(), self.ci.root_layer.clone())),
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
                        Some(layer) if n != self.ci.name_norm => {
                            Some((format!("crate {n}"), Some(layer.clone())))
                        }
                        _ => None,
                    }
                }
            }
        };
        let Some((what, Some(to))) = target else {
            return;
        };
        if to != from && !self.world.edges.contains(&(from.to_string(), to.clone())) {
            self.push(
                rules::LAYER_EDGE,
                line,
                format!("{from} -> {to} is not an allowed edge ({what})"),
            );
        }
    }

    fn scan_tokens(&mut self, tokens: TokenStream) {
        let list: Vec<TokenTree> = tokens.into_iter().collect();
        for (i, token) in list.iter().enumerate() {
            match token {
                TokenTree::Literal(l) => {
                    let text = l.to_string();
                    if (text.starts_with('"') || text.starts_with('r'))
                        && let Ok(s) = syn::parse_str::<LitStr>(&text)
                    {
                        self.literal(&s.value(), l.span().start().line);
                    }
                }
                TokenTree::Group(g) => {
                    if g.delimiter() == Delimiter::Parenthesis
                        && i >= 2
                        && let (TokenTree::Punct(dot), TokenTree::Ident(name)) =
                            (&list[i - 2], &list[i - 1])
                        && dot.as_char() == '.'
                    {
                        let commas = g
                            .stream()
                            .into_iter()
                            .filter(|t| matches!(t, TokenTree::Punct(p) if p.as_char() == ','))
                            .count();
                        let arity = if g.stream().is_empty() { 0 } else { commas + 1 };
                        let name = name.to_string();
                        if call_min_args(&name).is_some_and(|min| arity >= min) {
                            self.call(&name, list[i - 1].span().start().line);
                        }
                    }
                    self.scan_tokens(g.stream());
                }
                _ => {}
            }
        }
    }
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

    // Attributes (doc comments, derive, serde) are not code.
    fn visit_attribute(&mut self, _node: &'ast syn::Attribute) {}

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
        if call_min_args(&name).is_some_and(|min| node.args.len() >= min) {
            self.call(&name, node.method.span().start().line);
        }
        visit::visit_expr_method_call(self, node);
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
        self.macros.push(name);
        let parsed = Punctuated::<Expr, Token![,]>::parse_terminated.parse2(node.tokens.clone());
        match parsed {
            Ok(args) => {
                for arg in &args {
                    self.visit_expr(arg);
                }
            }
            Err(_) => self.scan_tokens(node.tokens.clone()),
        }
        self.macros.pop();
    }
}
