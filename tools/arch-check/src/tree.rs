//! The module tree of one crate, walked from its root file(s) through the `mod name;` declarations. A file is
//! TEST code only when every way the module tree reaches it goes through a `#[cfg(test)]` declaration (or it
//! lives under the crate-level `tests/` directory, or a `[[test_glob]]` lists it and it holds nothing but test
//! items). A name such as `foo_tests.rs` proves nothing: a production module can carry any name.
//!
//! Only a light skeleton of each file (its `mod` declarations) is kept: the full syntax trees of a 190k-line
//! crate do not fit comfortably in memory, so the scan parses each file again when it visits it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Component, Path, PathBuf};
use syn::punctuated::Punctuated;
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
}

/// One `mod` declaration of a file.
pub struct ModDecl {
    name: String,
    test: bool,
    path_attr: Option<String>,
    /// Some for an inline `mod x { .. }`.
    inline: Option<Vec<ModDecl>>,
}

/// What one parsed file contributes to the tree walk.
pub struct Skel {
    pub decls: Vec<ModDecl>,
    /// The file starts with `#![cfg(test)]`.
    pub inner_test: bool,
    /// Every item of the file is an import or carries a test attribute (what a `[[test_glob]]` file must be).
    pub test_only: bool,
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

/// `#[cfg(test)]` (also `all(test, ..)`; not `not(test)`, not `any(test, X)`), `#[test]`, `#[tokio::test]`.
pub fn is_test_attr(attribute: &Attribute) -> bool {
    let path = attribute.path();
    if path.is_ident("test") {
        return true;
    }
    if path.segments.len() >= 2 && path.segments.last().is_some_and(|s| s.ident == "test") {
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

/// The `mod` declarations of a parsed file (recursing into inline modules).
fn decls_of(items: &[Item]) -> Vec<ModDecl> {
    items
        .iter()
        .filter_map(|item| {
            let Item::Mod(module) = item else { return None };
            let path_attr = module.attrs.iter().find_map(|a| match &a.meta {
                Meta::NameValue(nv) if nv.path.is_ident("path") => match &nv.value {
                    syn::Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Str(s),
                        ..
                    }) => Some(s.value()),
                    _ => None,
                },
                _ => None,
            });
            Some(ModDecl {
                name: module.ident.to_string(),
                test: is_test_attrs(&module.attrs),
                path_attr,
                inline: module.content.as_ref().map(|(_, inner)| decls_of(inner)),
            })
        })
        .collect()
}

pub fn skeleton(file: &syn::File) -> Skel {
    let inner_test = is_test_attrs(&file.attrs);
    let test_only = inner_test
        || file.items.iter().all(|item| {
            matches!(item, Item::Use(_) | Item::ExternCrate(_)) || is_test_attrs(item_attrs(item))
        });
    Skel {
        decls: decls_of(&file.items),
        inner_test,
        test_only,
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

fn clean(path: &Path) -> PathBuf {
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

struct Walk<'a> {
    skeletons: &'a HashMap<PathBuf, Skel>,
    tree: &'a mut Tree,
}

pub fn build(roots: &[Root], skeletons: &HashMap<PathBuf, Skel>) -> Tree {
    let mut tree = Tree::default();
    let mut walk = Walk {
        skeletons,
        tree: &mut tree,
    };
    for root in roots {
        walk.file(&root.file, &[], root.test, root.primary, true);
    }
    tree
}

impl Walk<'_> {
    /// Visit one file. A file reached first through a test declaration and later through a production one
    /// becomes production (and so do its children): test code is what NO production path reaches.
    fn file(
        &mut self,
        file: &Path,
        modpath: &[String],
        test: bool,
        primary: bool,
        mod_rs_like: bool,
    ) {
        let Some(skel) = self.skeletons.get(file) else {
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
        let base = if mod_rs_like {
            dir.clone()
        } else {
            let stem = file.file_stem().map(PathBuf::from).unwrap_or_default();
            dir.join(stem)
        };
        self.decls(&skel.decls, &base, &dir, modpath, test, primary);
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
            let Some(file) = candidates
                .into_iter()
                .find(|c| self.skeletons.contains_key(c))
            else {
                continue;
            };
            if primary && modpath.is_empty() {
                self.tree.top_files.insert(name.clone(), file.clone());
            }
            let mod_rs_like = via_path || file.file_name().is_some_and(|n| n == "mod.rs");
            self.file(&file, &child_path, child_test, primary, mod_rs_like);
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
}
