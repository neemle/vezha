//! S-RAW-0b (QA finding 1): what a name stands for. `use diesel::dsl as d;` makes `d::sql::<Bool>("..")` the escape hatch
//! `diesel::dsl::sql`, and the old rule saw only the path as spelled. The table here is built from every `use` / `extern crate`
//! of the WORKSPACE (also the ones inside free-form macro bodies, which only a token walk can read), keeps the entries
//! that lead to a crate or item the SQL rules watch (diesel, diesel-async, diesel_migrations, sea-query, sea-orm, the process
//! `Command`; and, transitively, the names of other entries: `pub use crate::x::d;`), and resolves a path by replacing any
//! segment that is such a name with what it stands for, to a depth of 6.
//!
//! It is flat on purpose (one table per workspace, a name has every target it is given anywhere): Rust scoping is not
//! modelled, so the resolution can only produce MORE candidates than the compiler would, never fewer. The price is a false
//! positive when an unrelated module shares a name with an alias of a watched path AND the rest of the path is an escape hatch
//! (`d::sql(..)` of a local module `d`); there is none in the tree and an `[[ignore]]` waives one.

use crate::visit::idstr;
use proc_macro2::{TokenStream, TokenTree};
use std::collections::{BTreeSet, HashMap};
use syn::UseTree;
use syn::visit::{self, Visit};

/// The crates whose paths the SQL rules judge: an alias of one of these is followed.
pub const WATCHED_ROOTS: &[&str] = &[
    "diesel",
    "diesel_async",
    "diesel_migrations",
    "sea_query",
    "sea_orm",
];

/// One alias: the local name and the full path it stands for.
pub type Entry = (String, Vec<String>);

fn norm(name: &str) -> String {
    name.replace('-', "_")
}

fn interesting(target: &[String]) -> bool {
    target
        .first()
        .is_some_and(|f| WATCHED_ROOTS.contains(&norm(f).as_str()))
        || target.last().is_some_and(|l| l == "Command")
        || target.iter().any(|s| s == "process")
        // `use diesel::*; use dsl as d;`: a module of diesel brought in by a glob
        || target
            .first()
            .is_some_and(|f| matches!(f.as_str(), "dsl" | "expression" | "sql_literal" | "query_builder"))
}

/// Every alias a `use` tree defines (globs define none: the glob prefix is not a name).
pub fn flatten_alias(tree: &UseTree, prefix: &mut Vec<String>, out: &mut Vec<Entry>) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(idstr(&p.ident));
            flatten_alias(&p.tree, prefix, out);
            prefix.pop();
        }
        UseTree::Name(n) => {
            let ident = idstr(&n.ident);
            if ident == "self" {
                if let Some(name) = prefix.last() {
                    out.push((name.clone(), prefix.clone()));
                }
            } else {
                let mut target = prefix.clone();
                target.push(ident.clone());
                out.push((ident, target));
            }
        }
        UseTree::Rename(r) => {
            let name = idstr(&r.rename);
            let ident = idstr(&r.ident);
            let mut target = prefix.clone();
            if ident != "self" {
                target.push(ident);
            }
            if name != "_" && !target.is_empty() {
                out.push((name, target));
            }
        }
        UseTree::Glob(_) => {}
        UseTree::Group(g) => {
            for item in &g.items {
                flatten_alias(item, prefix, out);
            }
        }
    }
}

struct Collector<'a> {
    out: &'a mut Vec<Entry>,
}

impl Collector<'_> {
    /// `use a::b as c;` and `extern crate a as b;` inside the tokens of a macro body.
    fn tokens(&mut self, tokens: TokenStream) {
        let list: Vec<TokenTree> = tokens.into_iter().collect();
        let mut i = 0;
        while i < list.len() {
            match &list[i] {
                TokenTree::Ident(id) if id == "use" => {
                    let end = list[i..]
                        .iter()
                        .position(|t| matches!(t, TokenTree::Punct(p) if p.as_char() == ';'))
                        .map_or(list.len(), |p| i + p);
                    let body: TokenStream = list[i + 1..end].iter().cloned().collect();
                    if let Ok(tree) = syn::parse2::<UseTree>(body) {
                        flatten_alias(&tree, &mut Vec::new(), self.out);
                    }
                    i = end;
                }
                TokenTree::Ident(id) if id == "extern" => {
                    // extern crate a as b;
                    if matches!(list.get(i + 1), Some(TokenTree::Ident(c)) if c == "crate")
                        && let Some(TokenTree::Ident(name)) = list.get(i + 2)
                    {
                        let name = idstr(name);
                        let alias = match (list.get(i + 3), list.get(i + 4)) {
                            (Some(TokenTree::Ident(a)), Some(TokenTree::Ident(b))) if a == "as" => {
                                idstr(b)
                            }
                            _ => name.clone(),
                        };
                        if name != "self" && alias != "_" {
                            self.out.push((alias, vec![name]));
                        }
                    }
                }
                TokenTree::Group(g) => self.tokens(g.stream()),
                _ => {}
            }
            i += 1;
        }
    }
}

impl<'ast> Visit<'ast> for Collector<'_> {
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        flatten_alias(&node.tree, &mut Vec::new(), self.out);
    }

    fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
        let name = idstr(&node.ident);
        if name == "self" {
            return;
        }
        match &node.rename {
            Some((_, alias)) => {
                let alias = idstr(alias);
                if alias != "_" {
                    self.out.push((alias, vec![name]));
                }
            }
            None => self.out.push((name.clone(), vec![name])),
        }
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        self.tokens(node.tokens.clone());
        visit::visit_macro(self, node);
    }
}

/// The raw aliases of one parsed file.
pub fn collect(file: &syn::File) -> Vec<Entry> {
    let mut out = Vec::new();
    Collector { out: &mut out }.visit_file(file);
    out
}

/// The workspace table: only the entries that lead to something watched.
#[derive(Default)]
pub struct Aliases {
    map: HashMap<String, Vec<Vec<String>>>,
}

impl Aliases {
    pub fn build(raw: Vec<Entry>) -> Aliases {
        // keep an entry when it leads to a watched root, or mentions a name that is kept (`pub use crate::x::d;`)
        let mut kept: BTreeSet<usize> = BTreeSet::new();
        let mut names: BTreeSet<String> = BTreeSet::new();
        loop {
            let mut grew = false;
            for (i, (name, target)) in raw.iter().enumerate() {
                if kept.contains(&i) {
                    continue;
                }
                let leads = interesting(target)
                    || target.iter().any(|s| {
                        names.contains(s) && !matches!(s.as_str(), "crate" | "self" | "super")
                    });
                if leads {
                    kept.insert(i);
                    names.insert(name.clone());
                    grew = true;
                }
            }
            if !grew {
                break;
            }
        }
        let mut map: HashMap<String, Vec<Vec<String>>> = HashMap::new();
        for i in kept {
            let (name, target) = &raw[i];
            // an entry that maps a name to itself (`use diesel;`) says nothing
            if target.len() == 1 && target[0] == *name {
                continue;
            }
            let targets = map.entry(name.clone()).or_default();
            if !targets.contains(target) {
                targets.push(target.clone());
            }
        }
        Aliases { map }
    }

    /// What this single name stands for (a call `raw::<Bool>("..")` of `use diesel::dsl::sql as raw;`).
    pub fn of(&self, name: &str) -> &[Vec<String>] {
        self.map.get(name).map_or(&[], Vec::as_slice)
    }

    /// Every path `segs` can stand for once its alias segments are replaced (not `segs` itself).
    pub fn resolutions(&self, segs: &[String]) -> Vec<Vec<String>> {
        let mut out: Vec<Vec<String>> = Vec::new();
        if self.map.is_empty() {
            return out;
        }
        let mut stack = vec![(segs.to_vec(), 0usize)];
        while let Some((current, depth)) = stack.pop() {
            if depth >= 6 {
                continue;
            }
            for i in 0..current.len() {
                let Some(targets) = self.map.get(&current[i]) else {
                    continue;
                };
                for target in targets {
                    let mut next = target.clone();
                    next.extend_from_slice(&current[i + 1..]);
                    if next != current && next != segs && !out.contains(&next) {
                        out.push(next.clone());
                        stack.push((next, depth + 1));
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(sources: &[&str]) -> Aliases {
        let mut raw = Vec::new();
        for src in sources {
            raw.extend(collect(&syn::parse_file(src).expect("the case parses")));
        }
        Aliases::build(raw)
    }

    fn path(text: &str) -> Vec<String> {
        text.split("::").map(str::to_string).collect()
    }

    fn resolves(a: &Aliases, text: &str, to: &str) -> bool {
        a.resolutions(&path(text)).contains(&path(to))
    }

    #[test]
    fn module_aliases_and_renames_are_followed() {
        let a = table(&[
            "use diesel::dsl as d; use diesel::{expression::sql_literal as sl, sql_types::Bool}; use diesel::dsl::{self as e};",
            "use diesel::sql_query as q; extern crate diesel as dz; use diesel::dsl::sql as raw;",
        ]);
        assert!(resolves(&a, "d::sql", "diesel::dsl::sql"));
        assert!(resolves(
            &a,
            "sl::sql",
            "diesel::expression::sql_literal::sql"
        ));
        assert!(resolves(&a, "e::sql", "diesel::dsl::sql"));
        assert!(resolves(&a, "dz::dsl::sql", "diesel::dsl::sql"));
        assert!(a.of("q").contains(&path("diesel::sql_query")));
        assert!(a.of("raw").contains(&path("diesel::dsl::sql")));
        // not watched: not kept
        let b = table(&["use std::collections::HashMap as M; use serde::Serialize as S;"]);
        assert!(b.of("M").is_empty() && b.of("S").is_empty());
    }

    #[test]
    fn re_exports_chain_across_files_and_inside_macro_bodies() {
        let a = table(&[
            "pub mod x { pub use diesel::dsl as d; }",
            "use crate::x::d; use crate::x::d as e2;",
            "macro_rules! id { ($($t:tt)*) => { $($t)* } } id! { use diesel::query_builder::functions as fns; }",
        ]);
        assert!(resolves(&a, "d::sql", "diesel::dsl::sql"));
        assert!(resolves(&a, "e2::sql", "diesel::dsl::sql"));
        assert!(resolves(
            &a,
            "fns::sql_query",
            "diesel::query_builder::functions::sql_query"
        ));
        assert!(resolves(&a, "x::d::sql", "diesel::dsl::sql"));
    }

    #[test]
    fn a_self_referential_chain_terminates() {
        let a = table(&["use diesel as diesel; use a::b as c; use c::d as a;"]);
        let _ = a.resolutions(&path("a::b::c"));
    }
}
