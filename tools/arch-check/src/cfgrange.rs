//! S-RAW-0e (QA finding 1 of round 3): the line ranges of a source file that sit under a `cfg(..)` predicate that NONE of the
//! configurations of the compiler guard (`scripts/ci/check-sql-lint.sh`, `PROD_RUNS`) satisfies.
//!
//! The compiler guard type-checks the product {dev, release} x {glibc x86_64, musl x86_64, musl aarch64} with default features. Code
//! behind `cfg(windows)`, `cfg(target_os = "macos")`, `cfg(feature = "x")`, `cfg(all(unix, windows))` is read by no one of those runs: clippy
//! never sees it, and neither does the compiled-set check (the FILE is compiled, the block is not). A raw-SQL finding of the scan inside
//! such a range is the only reader that code has, so it gets a second finding (`raw-sql-under-uncompiled-cfg`, not waivable), and the
//! owner decides whether that configuration is a product (and is then added to `PROD_RUNS`).
//!
//! The ranges are read lexically (a token walk with the spans of `proc-macro2`), over-approximating where the grammar is open: the gated
//! thing is taken to end at the next `;` or `,` of the same level, an item or block at its closing brace. An over-long range can only make a
//! raw-SQL finding of the same file a twin, never hide one. `test` is false in every configuration, so a `cfg(test)` range is "uncovered" too;
//! the visitor only asks about code that is not test code.

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use std::str::FromStr;

/// One configuration of the guard: (debug assertions, target arch, target env).
const CONFIGS: &[(bool, &str, &str)] = &[
    (true, "x86_64", "gnu"),
    (false, "x86_64", "gnu"),
    (true, "x86_64", "musl"),
    (false, "x86_64", "musl"),
    (true, "aarch64", "musl"),
    (false, "aarch64", "musl"),
];

enum Pred {
    Atom(String),
    Pair(String, String),
    All(Vec<Pred>),
    Any(Vec<Pred>),
    Not(Box<Pred>),
    /// a shape the reader does not know: false everywhere (so the range counts as uncovered: fail closed)
    Unknown,
}

fn parse_list(stream: TokenStream) -> Vec<Pred> {
    let mut items: Vec<Vec<TokenTree>> = vec![Vec::new()];
    for t in stream {
        match &t {
            TokenTree::Punct(p) if p.as_char() == ',' => items.push(Vec::new()),
            _ => items.last_mut().expect("never empty").push(t),
        }
    }
    items
        .into_iter()
        .filter(|i| !i.is_empty())
        .map(|i| parse_pred(&i))
        .collect()
}

fn parse_pred(toks: &[TokenTree]) -> Pred {
    let Some(TokenTree::Ident(name)) = toks.first() else {
        return Pred::Unknown;
    };
    let name = name.to_string();
    match toks.get(1) {
        None => Pred::Atom(name),
        Some(TokenTree::Punct(p)) if p.as_char() == '=' && toks.len() == 3 => match &toks[2] {
            TokenTree::Literal(l) => {
                let text = l.to_string();
                match text.strip_prefix('"').and_then(|t| t.strip_suffix('"')) {
                    Some(v) => Pred::Pair(name, v.to_string()),
                    None => Pred::Unknown,
                }
            }
            _ => Pred::Unknown,
        },
        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis && toks.len() == 2 => {
            let inner = parse_list(g.stream());
            match name.as_str() {
                "all" => Pred::All(inner),
                "any" => Pred::Any(inner),
                "not" if inner.len() == 1 => Pred::Not(Box::new(inner.into_iter().next().expect("one"))),
                _ => Pred::Unknown,
            }
        }
        _ => Pred::Unknown,
    }
}

fn eval(p: &Pred, debug: bool, arch: &str, env: &str) -> bool {
    match p {
        Pred::Atom(a) => match a.as_str() {
            "unix" => true,
            "debug_assertions" => debug,
            _ => false, // windows, test, doc, miri, loom, fuzzing, ..
        },
        Pred::Pair(k, v) => match k.as_str() {
            "target_os" => v == "linux",
            "target_family" => v == "unix",
            "target_arch" => v == arch,
            "target_env" => v == env,
            "target_pointer_width" => v == "64",
            "target_endian" => v == "little",
            "target_vendor" => v == "unknown",
            "panic" => v == "unwind",
            "target_has_atomic" => matches!(v.as_str(), "8" | "16" | "32" | "64" | "ptr"),
            _ => false, // feature = ".." (default features are the guard's), target_feature, ..
        },
        Pred::All(l) => l.iter().all(|x| eval(x, debug, arch, env)),
        Pred::Any(l) => l.iter().any(|x| eval(x, debug, arch, env)),
        Pred::Not(x) => !eval(x, debug, arch, env),
        Pred::Unknown => false,
    }
}

/// Does some configuration of the guard satisfy the predicate (the tokens inside `cfg( .. )`)?
pub fn covered(stream: TokenStream) -> bool {
    let toks: Vec<TokenTree> = stream.into_iter().collect();
    let pred = parse_pred(&toks);
    CONFIGS
        .iter()
        .any(|(debug, arch, env)| eval(&pred, *debug, arch, env))
}

/// `#[cfg(..)]` / `#![cfg(..)]` at `i`: (is inner, index after the attribute, the predicate tokens).
fn cfg_attr_at(toks: &[TokenTree], i: usize) -> Option<(bool, usize, TokenStream)> {
    let TokenTree::Punct(p) = &toks[i] else {
        return None;
    };
    if p.as_char() != '#' {
        return None;
    }
    let (inner, at) = match toks.get(i + 1) {
        Some(TokenTree::Punct(b)) if b.as_char() == '!' => (true, i + 2),
        _ => (false, i + 1),
    };
    let Some(TokenTree::Group(g)) = toks.get(at) else {
        return None;
    };
    if g.delimiter() != Delimiter::Bracket {
        return None;
    }
    let body: Vec<TokenTree> = g.stream().into_iter().collect();
    match (body.first(), body.get(1)) {
        (Some(TokenTree::Ident(name)), Some(TokenTree::Group(pred)))
            if name == "cfg" && pred.delimiter() == Delimiter::Parenthesis && body.len() == 2 =>
        {
            Some((inner, at + 1, pred.stream()))
        }
        _ => None,
    }
}

fn first_line(t: &TokenTree) -> usize {
    t.span().start().line
}

fn last_line(t: &TokenTree) -> usize {
    match t {
        TokenTree::Group(g) => g.span_close().end().line,
        other => other.span().end().line,
    }
}

/// The index of the last token of the thing the attribute at `j - 1` gates (`j` = the first token after the attributes).
fn extent(toks: &[TokenTree], j: usize) -> usize {
    let Some(first) = toks.get(j) else {
        return j.saturating_sub(1);
    };
    if let TokenTree::Group(g) = first
        && g.delimiter() == Delimiter::Brace
    {
        return j;
    }
    let brace_ended = match first {
        TokenTree::Ident(w) => matches!(
            w.to_string().as_str(),
            "fn" | "mod" | "impl" | "struct" | "enum" | "trait" | "union" | "extern" | "macro_rules" | "pub" | "unsafe" | "async"
                | "if" | "match" | "loop" | "while" | "for" | "default"
        ),
        _ => false,
    };
    let mut k = j;
    while k < toks.len() {
        match &toks[k] {
            TokenTree::Punct(p) if p.as_char() == ';' => return k,
            TokenTree::Punct(p) if p.as_char() == ',' && !brace_ended => return k,
            TokenTree::Group(g) if brace_ended && g.delimiter() == Delimiter::Brace => {
                // `if .. { } else { }`: the chain goes on
                if matches!(toks.get(k + 1), Some(TokenTree::Ident(e)) if e == "else") {
                    k += 2;
                    continue;
                }
                return k;
            }
            _ => {}
        }
        k += 1;
    }
    toks.len() - 1
}

fn walk(toks: &[TokenTree], group: (usize, usize), out: &mut Vec<(usize, usize)>) {
    let mut i = 0;
    while i < toks.len() {
        if let Some((inner, after, pred)) = cfg_attr_at(toks, i) {
            if !covered(pred) {
                if inner {
                    out.push(group);
                } else {
                    let mut j = after;
                    while let Some((_, next, _)) = attr_any_at(toks, j) {
                        j = next;
                    }
                    let end = extent(toks, j);
                    let end_line = toks.get(end).map_or(first_line(&toks[i]), last_line);
                    out.push((first_line(&toks[i]), end_line.max(first_line(&toks[i]))));
                }
            }
            i = after;
            continue;
        }
        if let TokenTree::Group(g) = &toks[i] {
            let inner: Vec<TokenTree> = g.stream().into_iter().collect();
            walk(&inner, (g.span_open().start().line, g.span_close().end().line), out);
        }
        i += 1;
    }
}

/// Any attribute `#[..]` / `#![..]` at `i`: (is inner, index after it, ()).
fn attr_any_at(toks: &[TokenTree], i: usize) -> Option<(bool, usize, ())> {
    let TokenTree::Punct(p) = toks.get(i)? else {
        return None;
    };
    if p.as_char() != '#' {
        return None;
    }
    let (inner, at) = match toks.get(i + 1) {
        Some(TokenTree::Punct(b)) if b.as_char() == '!' => (true, i + 2),
        _ => (false, i + 1),
    };
    match toks.get(at) {
        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Bracket => Some((inner, at + 1, ())),
        _ => None,
    }
}

/// The inclusive line ranges of `source` that sit under a `cfg(..)` no guard configuration satisfies.
pub fn uncovered_ranges(source: &str) -> Vec<(usize, usize)> {
    if !source.contains("cfg") {
        return Vec::new();
    }
    let Ok(stream) = TokenStream::from_str(source) else {
        return Vec::new();
    };
    let toks: Vec<TokenTree> = stream.into_iter().collect();
    let mut out = Vec::new();
    let last = source.lines().count().max(1);
    walk(&toks, (1, last), &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(src: &str) -> Vec<(usize, usize)> {
        uncovered_ranges(src)
    }

    #[test]
    fn what_the_guard_compiles_is_covered() {
        for pred in [
            "unix",
            "not(test)",
            "debug_assertions",
            "not(debug_assertions)",
            "target_os = \"linux\"",
            "target_env = \"musl\"",
            "target_env = \"gnu\"",
            "target_arch = \"aarch64\"",
            "target_arch = \"x86_64\"",
            "all(target_env = \"musl\", not(debug_assertions))",
            "all(target_arch = \"aarch64\", target_env = \"musl\", debug_assertions)",
            "any(windows, unix)",
            "not(windows)",
            "not(feature = \"x\")",
            "all(unix, not(feature = \"x\"))",
            "target_pointer_width = \"64\"",
        ] {
            let src = format!("#[cfg({pred})]\nfn f() {{ a.query(b, c); }}\n");
            assert!(lines(&src).is_empty(), "{pred} is compiled by the guard");
        }
    }

    #[test]
    fn what_no_guard_configuration_compiles_is_uncovered() {
        for pred in [
            "windows",
            "not(unix)",
            "target_os = \"macos\"",
            "target_os = \"windows\"",
            "feature = \"x\"",
            "any(test, feature = \"test-support\")",
            "all(unix, windows)",
            "all(target_arch = \"aarch64\", target_env = \"gnu\")",
            "target_arch = \"x86\"",
            "target_has_atomic = \"128\"",
            "miri",
            "nonsense(1)",
        ] {
            let src = format!("#[cfg({pred})]\nfn f() {{ a.query(b, c); }}\n");
            assert_eq!(lines(&src), vec![(1, 2)], "{pred} is compiled by no guard configuration");
        }
    }

    #[test]
    fn the_extent_of_a_statement_an_arm_a_field_and_an_inner_attribute() {
        // an item ends at its brace group
        let r = lines("#[cfg(windows)]\nfn a() {\n  x();\n}\nfn b() { y(); }\n");
        assert_eq!(r, vec![(1, 4)]);
        // a statement of a block ends at its `;`
        let r = lines("fn f() {\n    one();\n    #[cfg(windows)]\n    two(a, b);\n    three();\n}\n");
        assert_eq!(r, vec![(3, 4)]);
        // a block statement ends at its closing brace, the else branch included
        let r = lines("fn f() {\n    #[cfg(windows)]\n    if a {\n        x();\n    } else {\n        y();\n    }\n    z();\n}\n");
        assert_eq!(r, vec![(2, 7)]);
        // a match arm ends at its comma
        let r = lines("fn f() { match a {\n    #[cfg(windows)]\n    1 => x(),\n    _ => y(),\n} }\n");
        assert_eq!(r, vec![(2, 3)]);
        // an inner attribute gates the whole enclosing group (here the file)
        let r = lines("#![cfg(windows)]\nfn a() {}\nfn b() {}\n");
        assert_eq!(r, vec![(1, 3)]);
        // a stacked attribute is part of the thing
        let r = lines("#[cfg(windows)]\n#[inline]\nfn a() {\n}\n");
        assert_eq!(r, vec![(1, 4)]);
        // `not(test)` and `unix` are no range at all
        assert!(lines("#[cfg(not(test))]\nfn a() {}\n#[cfg(unix)]\nfn b() {}\n").is_empty());
    }
}
