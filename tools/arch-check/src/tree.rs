//! The module tree of one crate, walked from its root file(s) through the `mod name;` declarations and the `include!`
//! calls. A file is TEST code only when every way the module tree reaches it goes through a `#[cfg(test)]` declaration (or it
//! lives under the crate-level `tests/` directory, or a `[[test_glob]]` lists it and it holds nothing but test
//! items). A name such as `foo_tests.rs` proves nothing: a production module can carry any name.
//!
//! S-RAW-0b: `include!("x.rs")` is followed like a `mod` (a file reached by ANY production path is production, whatever else
//! names it), `#[path = ".."]` and `include!` may point outside the crate directory (the file is loaded on demand), and a
//! `path` hidden in `#[cfg_attr(.., path = "..")]` is read.
//!
//! Only a light skeleton of each file (its `mod` declarations and includes) is kept: the full syntax trees of a 190k-line
//! crate do not fit comfortably in memory, so the scan parses each file again when it visits it.

use proc_macro2::{TokenStream, TokenTree};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Attribute, Item, Meta, Token};

pub struct FileInfo {
    pub test: bool,
    /// Module path of the file inside its crate ([] for the root file).
    pub modpath: Vec<String>,
}

#[derive(Default)]
pub struct Tree {
    pub files: HashMap<PathBuf, FileInfo>,
    /// Names of the modules declared in the root file, and the file of each.
    pub top_files: BTreeMap<String, PathBuf>,
    pub top_names: BTreeSet<String>,
    /// `include!` calls of production code whose argument is not a literal path (the file cannot be located): (file, line).
    pub unresolved: BTreeSet<(PathBuf, usize)>,
}

/// One `mod` declaration of a file.
pub struct ModDecl {
    name: String,
    test: bool,
    path_attr: Option<String>,
    /// Some for an inline `mod x { .. }`.
    inline: Option<Vec<ModDecl>>,
}

/// What an `include!(..)` names.
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum IncludeSpec {
    /// A literal path, relative to the including file, or to the crate directory with `env!("CARGO_MANIFEST_DIR")`.
    Lit { path: String, manifest_dir: bool },
    /// Anything else (`OUT_DIR`, a constant, a macro): the checker cannot tell which file it is.
    Unresolved,
}

/// One `include!(..)` of a file.
pub struct Include {
    pub spec: IncludeSpec,
    /// The call sits in a `#[cfg(test)]` item.
    pub test: bool,
    pub line: usize,
}

/// What one parsed file contributes to the tree walk.
pub struct Skel {
    pub decls: Vec<ModDecl>,
    pub includes: Vec<Include>,
    /// The file starts with `#![cfg(test)]`.
    pub inner_test: bool,
    /// Every item of the file is an import or carries a test attribute (what a `[[test_glob]]` file must be).
    pub test_only: bool,
    /// The names the file's `use` / `extern crate` items define (S-RAW-0b: the workspace alias table).
    pub aliases: Vec<crate::alias::Entry>,
}

/// Does the `cfg` predicate hold ONLY in a test build? `test`, `all(test, ..)`, `any(test, test)`; never
/// `not(..)`, never `any(test, feature = "x")` (the feature builds compile the item into production).
fn implies_test(meta: &Meta) -> bool {
    match meta {
        Meta::Path(path) => path.is_ident("test"),
        Meta::NameValue(_) => false,
        Meta::List(list) => {
            let Ok(args) = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            else {
                return false;
            };
            if list.path.is_ident("all") {
                args.iter().any(implies_test)
            } else if list.path.is_ident("any") {
                !args.is_empty() && args.iter().all(implies_test)
            } else {
                false
            }
        }
    }
}

/// The attribute macros that turn a function into a test: `#[test]` and the runtimes' own (`#[tokio::test]`, `#[sqlx::test]`,
/// ..). A path that merely ENDS in `test` proves nothing (`#[foo::test]` can be any attribute macro that leaves the item in
/// the production build), so only these names count.
const TEST_ATTR_PATHS: &[&[&str]] = &[
    &["test"],
    &["rstest"],
    &["tokio", "test"],
    &["sqlx", "test"],
    &["async_std", "test"],
    &["actix_rt", "test"],
    &["actix_web", "test"],
    &["tokio_test", "test"],
];

/// `#[cfg(test)]` (also `all(test, ..)`; not `not(test)`, not `any(test, X)`), `#[test]`, `#[tokio::test]`.
pub fn is_test_attr(attribute: &Attribute) -> bool {
    let path = attribute.path();
    let segs: Vec<String> = path
        .segments
        .iter()
        .map(|s| crate::visit::idstr(&s.ident))
        .collect();
    if TEST_ATTR_PATHS
        .iter()
        .any(|p| p.len() == segs.len() && p.iter().zip(&segs).all(|(a, b)| a == b))
    {
        return true;
    }
    if path.is_ident("cfg")
        && let Meta::List(list) = &attribute.meta
        && let Ok(args) = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
    {
        // `#[cfg(a, b)]` is not valid Rust; one predicate is the norm
        return args.len() == 1 && args.iter().all(implies_test);
    }
    false
}

pub fn is_test_attrs(attributes: &[Attribute]) -> bool {
    attributes.iter().any(is_test_attr)
}

fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::ForeignMod(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::TraitAlias(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

/// The string of a `path = ".."` attribute, also inside `#[cfg_attr(<predicate>, .., path = "..")]` (the predicate is not
/// evaluated: both builds are followed, the conservative reading).
fn path_attr_of(attrs: &[Attribute]) -> Option<String> {
    fn from_meta(meta: &Meta) -> Option<String> {
        match meta {
            Meta::NameValue(nv) if nv.path.is_ident("path") => match &nv.value {
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(s),
                    ..
                }) => Some(s.value()),
                _ => None,
            },
            Meta::List(list) if list.path.is_ident("cfg_attr") => list
                .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                .ok()?
                .iter()
                .skip(1)
                .find_map(from_meta),
            _ => None,
        }
    }
    attrs.iter().find_map(|a| from_meta(&a.meta))
}

/// The `mod` declarations of a parsed file (recursing into inline modules).
fn decls_of(items: &[Item]) -> Vec<ModDecl> {
    items
        .iter()
        .filter_map(|item| {
            let Item::Mod(module) = item else { return None };
            Some(ModDecl {
                name: module.ident.to_string(),
                test: is_test_attrs(&module.attrs),
                path_attr: path_attr_of(&module.attrs),
                inline: module.content.as_ref().map(|(_, inner)| decls_of(inner)),
            })
        })
        .collect()
}

/// The literal text of an `include!(..)` argument: string literals, `concat!` of them and `env!("CARGO_MANIFEST_DIR")`.
/// `None`: anything else.
fn flatten_include(tokens: TokenStream, text: &mut String, manifest: &mut bool) -> Option<()> {
    let list: Vec<TokenTree> = tokens.into_iter().collect();
    let mut i = 0;
    while i < list.len() {
        match &list[i] {
            TokenTree::Literal(l) => {
                let s = syn::parse_str::<syn::LitStr>(&l.to_string()).ok()?;
                text.push_str(&s.value());
            }
            TokenTree::Punct(p) if p.as_char() == ',' => {}
            TokenTree::Ident(id)
                if (id == "concat" || id == "env")
                    && matches!(list.get(i + 1), Some(TokenTree::Punct(p)) if p.as_char() == '!') =>
            {
                let Some(TokenTree::Group(g)) = list.get(i + 2) else {
                    return None;
                };
                if id == "env" {
                    let var: syn::LitStr = syn::parse2(g.stream()).ok()?;
                    if var.value() != "CARGO_MANIFEST_DIR" {
                        return None;
                    }
                    *manifest = true;
                } else {
                    flatten_include(g.stream(), text, manifest)?;
                }
                i += 2;
            }
            _ => return None,
        }
        i += 1;
    }
    Some(())
}

/// What the argument tokens of an `include!` name.
pub fn include_spec(tokens: &TokenStream) -> IncludeSpec {
    let mut text = String::new();
    let mut manifest = false;
    match flatten_include(tokens.clone(), &mut text, &mut manifest) {
        Some(()) if !text.is_empty() => IncludeSpec::Lit {
            path: text,
            manifest_dir: manifest,
        },
        _ => IncludeSpec::Unresolved,
    }
}

/// Finds the `include!(..)` calls of a file with the `#[cfg(test)]` state of each.
struct IncludeFinder {
    test_depth: usize,
    found: Vec<Include>,
}

impl IncludeFinder {
    fn macro_call(&mut self, mac: &syn::Macro) {
        let last = mac.path.segments.last();
        if last.is_some_and(|s| s.ident == "include") {
            self.found.push(Include {
                spec: include_spec(&mac.tokens),
                test: self.test_depth > 0,
                line: last.map_or(0, |s| s.ident.span().start().line),
            });
        } else {
            // a free-form macro body keeps its `include ! (..)` as tokens
            self.tokens(&mac.tokens);
        }
    }

    fn tokens(&mut self, tokens: &TokenStream) {
        let list: Vec<TokenTree> = tokens.clone().into_iter().collect();
        for (i, token) in list.iter().enumerate() {
            match token {
                TokenTree::Group(g) => self.tokens(&g.stream()),
                TokenTree::Ident(id)
                    if id == "include"
                        && matches!(list.get(i + 1), Some(TokenTree::Punct(p)) if p.as_char() == '!') =>
                {
                    if let Some(TokenTree::Group(g)) = list.get(i + 2) {
                        self.found.push(Include {
                            spec: include_spec(&g.stream()),
                            test: self.test_depth > 0,
                            line: id.span().start().line,
                        });
                    }
                }
                _ => {}
            }
        }
    }
}

macro_rules! scoped_inc {
    ($($method:ident $ty:ty => $walk:path),* $(,)?) => {
        $(fn $method(&mut self, node: &'ast $ty) {
            let test = is_test_attrs(&node.attrs);
            if test { self.test_depth += 1; }
            $walk(self, node);
            if test { self.test_depth -= 1; }
        })*
    };
}

impl<'ast> Visit<'ast> for IncludeFinder {
    scoped_inc! {
        visit_item_fn syn::ItemFn => visit::visit_item_fn,
        visit_item_mod syn::ItemMod => visit::visit_item_mod,
        visit_item_impl syn::ItemImpl => visit::visit_item_impl,
        visit_item_struct syn::ItemStruct => visit::visit_item_struct,
        visit_item_enum syn::ItemEnum => visit::visit_item_enum,
        visit_item_const syn::ItemConst => visit::visit_item_const,
        visit_item_static syn::ItemStatic => visit::visit_item_static,
        visit_item_trait syn::ItemTrait => visit::visit_item_trait,
        visit_impl_item_fn syn::ImplItemFn => visit::visit_impl_item_fn,
        visit_trait_item_fn syn::TraitItemFn => visit::visit_trait_item_fn,
        visit_item_macro syn::ItemMacro => visit::visit_item_macro,
        visit_stmt_macro syn::StmtMacro => visit::visit_stmt_macro,
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        self.macro_call(node);
    }
}

pub fn skeleton(file: &syn::File) -> Skel {
    let inner_test = is_test_attrs(&file.attrs);
    let test_only = inner_test
        || file.items.iter().all(|item| {
            matches!(item, Item::Use(_) | Item::ExternCrate(_)) || is_test_attrs(item_attrs(item))
        });
    let mut finder = IncludeFinder {
        test_depth: usize::from(inner_test),
        found: Vec::new(),
    };
    finder.visit_file(file);
    Skel {
        decls: decls_of(&file.items),
        includes: finder.found,
        inner_test,
        test_only,
        aliases: crate::alias::collect(file),
    }
}

/// One root of the module tree of a crate (`src/main.rs`, `src/lib.rs`, a binary, a build script, ...).
pub struct Root {
    pub file: PathBuf,
    /// Test target (`tests/*.rs`): everything below is test code.
    pub test: bool,
    /// The crate's own `main.rs` / `lib.rs`: its top-level modules are what `crate::name` resolves to.
    pub primary: bool,
}

/// An extra crate root next to `main.rs` / `lib.rs`: `Some(is_test_target)` for a path inside the crate.
pub fn aux_root(in_crate: &str) -> Option<bool> {
    let parts: Vec<&str> = in_crate.split('/').collect();
    match parts.as_slice() {
        ["build.rs"] => Some(false),
        ["src", "bin", f] if f.ends_with(".rs") => Some(false),
        ["src", "bin", _, "main.rs"] => Some(false),
        ["examples" | "benches", f] if f.ends_with(".rs") => Some(false),
        ["examples" | "benches", _, "main.rs"] => Some(false),
        ["tests", f] if f.ends_with(".rs") => Some(true),
        ["tests", _, "main.rs"] => Some(true),
        _ => None,
    }
}

/// Files under the crate-level `tests/` directory (integration tests) are test code.
pub fn in_crate_tests_dir(in_crate: &str) -> bool {
    in_crate.starts_with("tests/")
}

pub fn clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Parse one source text into its skeleton; the error is (line, message).
pub fn parse_skel(text: &str) -> Result<Skel, (usize, String)> {
    syn::parse_file(text)
        .map(|ast| skeleton(&ast))
        .map_err(|e| (e.span().start().line, e.to_string()))
}

/// The skeletons of every Rust file the walk may touch, keyed by absolute path. A path that no directory walk found (a
/// `#[path]` or an `include!` that points into a dot-directory, out of the crate or into another crate) is loaded on demand,
/// when it lies under the repository root.
pub struct Skeletons {
    root: PathBuf,
    pub map: HashMap<PathBuf, Rc<Skel>>,
    pub texts: HashMap<PathBuf, String>,
    /// Files loaded on demand, in the order they were first reached.
    pub loaded: Vec<PathBuf>,
    failed: HashSet<PathBuf>,
    /// `.rs` files loaded on demand that did not parse: (file, line, message).
    pub parse_errors: Vec<(PathBuf, usize, String)>,
}

impl Skeletons {
    pub fn new(root: &Path) -> Self {
        Skeletons {
            root: clean(root),
            map: HashMap::new(),
            texts: HashMap::new(),
            loaded: Vec::new(),
            failed: HashSet::new(),
            parse_errors: Vec::new(),
        }
    }

    /// Register a file the directory walk found (its text is kept for the scan).
    pub fn add(&mut self, path: PathBuf, text: String) -> Result<(), (usize, String)> {
        let result = parse_skel(&text).map(|skel| {
            self.map.insert(path.clone(), Rc::new(skel));
        });
        if result.is_err() {
            // reported by the caller once; the walk must not try (and report) it again
            self.failed.insert(path.clone());
        }
        self.texts.insert(path, text);
        result
    }

    pub fn get(&mut self, path: &Path) -> Option<Rc<Skel>> {
        if let Some(skel) = self.map.get(path) {
            return Some(skel.clone());
        }
        // only a file inside the repository is read (a relative root of `.` is the empty path: it is a prefix of everything)
        let inside = path.starts_with(&self.root)
            && !(self.root.as_os_str().is_empty() && path.is_absolute())
            && !path.components().any(|c| c == Component::ParentDir);
        if self.failed.contains(path) || !inside || !path.is_file() {
            return None;
        }
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t.replace("\r\n", "\n"),
            Err(e) => {
                // S-RAW-0c: a path-loaded file that cannot be read is reported when it is a `.rs` file (a fragment of another
                // extension is rustc's business: it would refuse it as well)
                if path.extension().is_some_and(|x| x == "rs") {
                    self.parse_errors.push((
                        path.to_path_buf(),
                        0,
                        format!(
                            "the file cannot be read as UTF-8 Rust source ({e}): nothing in it was checked"
                        ),
                    ));
                }
                self.failed.insert(path.to_path_buf());
                return None;
            }
        };
        match parse_skel(&text) {
            Ok(skel) => {
                let skel = Rc::new(skel);
                self.map.insert(path.to_path_buf(), skel.clone());
                self.texts.insert(path.to_path_buf(), text);
                self.loaded.push(path.to_path_buf());
                Some(skel)
            }
            Err((line, message)) => {
                // an included fragment (`.inc`, `.txt`) need not be a whole Rust file; a `.rs` file must
                if path.extension().is_some_and(|e| e == "rs") {
                    self.parse_errors.push((path.to_path_buf(), line, message));
                }
                self.failed.insert(path.to_path_buf());
                None
            }
        }
    }
}

struct Walk<'a> {
    sk: &'a mut Skeletons,
    tree: &'a mut Tree,
    crate_dir: &'a Path,
}

pub fn build(roots: &[Root], crate_dir: &Path, sk: &mut Skeletons) -> Tree {
    let mut tree = Tree::default();
    let mut walk = Walk {
        sk,
        tree: &mut tree,
        crate_dir,
    };
    for root in roots {
        walk.file(&root.file, &[], root.test, root.primary, true, None);
    }
    tree
}

impl Walk<'_> {
    /// Visit one file. A file reached first through a test declaration and later through a production one
    /// becomes production (and so do its children): test code is what NO production path reaches. `base_override`: an
    /// `include!`d file resolves its own `mod x;` against the directory of the file that includes it.
    fn file(
        &mut self,
        file: &Path,
        modpath: &[String],
        test: bool,
        primary: bool,
        mod_rs_like: bool,
        base_override: Option<&Path>,
    ) {
        let cleaned = clean(file);
        let file = cleaned.as_path();
        let Some(skel) = self.sk.get(file) else {
            return;
        };
        let test = test || skel.inner_test;
        match self.tree.files.get_mut(file) {
            Some(info) if info.test && !test => info.test = false,
            Some(_) => return,
            None => {
                self.tree.files.insert(
                    file.to_path_buf(),
                    FileInfo {
                        test,
                        modpath: modpath.to_vec(),
                    },
                );
            }
        }
        let dir = file.parent().unwrap_or(Path::new("")).to_path_buf();
        let base = match base_override {
            Some(b) => b.to_path_buf(),
            None if mod_rs_like => dir.clone(),
            None => {
                let stem = file.file_stem().map(PathBuf::from).unwrap_or_default();
                dir.join(stem)
            }
        };
        self.decls(&skel.decls, &base, &dir, modpath, test, primary);
        for include in &skel.includes {
            let include_test = test || include.test;
            match &include.spec {
                IncludeSpec::Lit { path, manifest_dir } => {
                    let target = if *manifest_dir {
                        clean(&self.crate_dir.join(path.trim_start_matches('/')))
                    } else {
                        clean(&dir.join(path))
                    };
                    self.file(&target, modpath, include_test, primary, false, Some(&base));
                }
                IncludeSpec::Unresolved => {
                    if !include_test {
                        self.tree
                            .unresolved
                            .insert((file.to_path_buf(), include.line));
                    }
                }
            }
        }
    }

    /// `base`: where `mod x;` looks for `x.rs` / `x/mod.rs`. `path_base`: what a `#[path = ".."]` is relative to
    /// (the directory of the file for a declaration in the file itself, the inline module's directory inside
    /// an inline module).
    fn decls(
        &mut self,
        decls: &[ModDecl],
        base: &Path,
        path_base: &Path,
        modpath: &[String],
        test: bool,
        primary: bool,
    ) {
        for module in decls {
            let name = module.name.clone();
            let child_test = test || module.test;
            let mut child_path = modpath.to_vec();
            child_path.push(name.clone());
            if primary && modpath.is_empty() {
                self.tree.top_names.insert(name.clone());
            }
            if let Some(inner) = &module.inline {
                let inner_base = base.join(&name);
                self.decls(
                    inner,
                    &inner_base,
                    &inner_base,
                    &child_path,
                    child_test,
                    primary,
                );
                continue;
            }
            let (candidates, via_path) = match &module.path_attr {
                Some(p) => (vec![clean(&path_base.join(p))], true),
                None => (
                    vec![
                        clean(&base.join(format!("{name}.rs"))),
                        clean(&base.join(&name).join("mod.rs")),
                    ],
                    false,
                ),
            };
            let Some(file) = candidates.into_iter().find(|c| self.sk.get(c).is_some()) else {
                continue;
            };
            if primary && modpath.is_empty() {
                self.tree.top_files.insert(name.clone(), file.clone());
            }
            let mod_rs_like = via_path || file.file_name().is_some_and(|n| n == "mod.rs");
            self.file(&file, &child_path, child_test, primary, mod_rs_like, None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attrs(src: &str) -> Vec<Attribute> {
        syn::parse_str::<syn::ItemFn>(&format!("{src} fn f() {{}}"))
            .unwrap()
            .attrs
    }

    #[test]
    fn cfg_predicates() {
        assert!(is_test_attrs(&attrs("#[cfg(test)]")));
        assert!(is_test_attrs(&attrs("#[test]")));
        assert!(is_test_attrs(&attrs("#[tokio::test]")));
        assert!(is_test_attrs(&attrs(
            "#[tokio::test(flavor = \"multi_thread\")]"
        )));
        assert!(is_test_attrs(&attrs("#[sqlx::test]")));
        assert!(is_test_attrs(&attrs("#[cfg(all(test, unix))]")));
        assert!(is_test_attrs(&attrs("#[cfg(any(test, test))]")));
        assert!(!is_test_attrs(&attrs(
            "#[cfg(any(test, feature = \"bench\"))]"
        )));
        assert!(!is_test_attrs(&attrs("#[cfg(not(test))]")));
        assert!(!is_test_attrs(&attrs("#[cfg(all(not(test), unix))]")));
        assert!(!is_test_attrs(&attrs("#[cfg_attr(test, derive(Debug))]")));
        assert!(!is_test_attrs(&attrs("#[cfg(feature = \"test\")]")));
    }

    /// S-RAW-0b (QA finding 7): a path that merely ENDS in `test` is not a test attribute.
    #[test]
    fn only_the_known_test_attribute_macros_make_test_code() {
        assert!(!is_test_attrs(&attrs("#[foo::test]")));
        assert!(!is_test_attrs(&attrs("#[mycrate::macros::test]")));
        assert!(!is_test_attrs(&attrs("#[testing]")));
        assert!(is_test_attrs(&attrs("#[rstest]")));
    }

    #[test]
    fn aux_roots() {
        assert_eq!(aux_root("build.rs"), Some(false));
        assert_eq!(aux_root("src/bin/tool.rs"), Some(false));
        assert_eq!(aux_root("src/bin/tool/main.rs"), Some(false));
        assert_eq!(aux_root("tests/api.rs"), Some(true));
        assert_eq!(aux_root("tests/common/mod.rs"), None);
        assert_eq!(aux_root("src/main.rs"), None);
        assert_eq!(aux_root("src/foo_tests.rs"), None);
    }

    #[test]
    fn lexical_clean() {
        assert_eq!(
            clean(Path::new("a/b/../c/./d.rs")),
            PathBuf::from("a/c/d.rs")
        );
    }

    fn skel(src: &str) -> Skel {
        parse_skel(src).expect("the case parses")
    }

    /// S-RAW-0b (QA finding 4a): the `include!` calls of a file, with their `cfg(test)` state and what they name.
    #[test]
    fn include_calls_are_found_with_their_test_state() {
        let s = skel(
            r#"
            include!("a.rs");
            #[cfg(test)]
            mod t { include!("b.rs"); }
            pub fn f() { include!("c.rs"); }
            #[cfg(test)]
            include!("d.rs");
            include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/e.rs"));
            include!(concat!(env!("OUT_DIR"), "/g.rs"));
            macro_rules! m { () => { include!("h.rs"); } }
            "#,
        );
        let lit = |p: &str, m: bool| IncludeSpec::Lit {
            path: p.into(),
            manifest_dir: m,
        };
        let got: Vec<(IncludeSpec, bool)> = s
            .includes
            .iter()
            .map(|i| (i.spec.clone(), i.test))
            .collect();
        assert!(got.contains(&(lit("a.rs", false), false)));
        assert!(got.contains(&(lit("b.rs", false), true)));
        assert!(got.contains(&(lit("c.rs", false), false)));
        assert!(got.contains(&(lit("d.rs", false), true)));
        assert!(got.contains(&(lit("/src/e.rs", true), false)));
        assert!(got.contains(&(IncludeSpec::Unresolved, false)));
        assert!(got.contains(&(lit("h.rs", false), false)));
    }

    /// S-RAW-0b: a `path` inside `cfg_attr` is read, and an `include!` of a production module's file makes it production
    /// even when a `#[cfg(test)]` declaration names it too.
    #[test]
    fn cfg_attr_path_and_include_make_a_file_production() {
        let s = skel(r#"#[cfg_attr(not(test), path = "x.rs")] mod h;"#);
        assert_eq!(s.decls[0].path_attr.as_deref(), Some("x.rs"));
        let s = skel(r#"#[cfg(test)] #[path = "y.rs"] mod h;"#);
        assert_eq!(s.decls[0].path_attr.as_deref(), Some("y.rs"));
        assert!(s.decls[0].test);
    }
}
