//! The module tree of one crate, walked from its root file through the `mod name;` declarations, so that a
//! file that is only reachable through `#[cfg(test)] mod x;` is test code (and so are its children).
//!
//! Only a light skeleton of each file (its `mod` declarations) is kept: the full syntax trees of a 190k-line
//! crate do not fit comfortably in memory, so the scan parses each file again when it visits it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use syn::{Attribute, Item, Meta};

pub struct FileInfo {
    pub test: bool,
    /// Module path of the file inside its crate ([] for the root file).
    pub modpath: Vec<String>,
}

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

/// `#[cfg(test)]` (also `all(test, ..)`, not `not(test)`), `#[test]`, `#[tokio::test]`.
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
    {
        let (mut has_test, mut has_not) = (false, false);
        scan(list.tokens.clone(), &mut has_test, &mut has_not);
        return has_test && !has_not;
    }
    false
}

fn scan(tokens: proc_macro2::TokenStream, has_test: &mut bool, has_not: &mut bool) {
    for token in tokens {
        match token {
            proc_macro2::TokenTree::Ident(ident) if ident == "test" => *has_test = true,
            proc_macro2::TokenTree::Ident(ident) if ident == "not" => *has_not = true,
            proc_macro2::TokenTree::Group(group) => scan(group.stream(), has_test, has_not),
            _ => {}
        }
    }
}

pub fn is_test_attrs(attributes: &[Attribute]) -> bool {
    attributes.iter().any(is_test_attr)
}

/// The `mod` declarations of a parsed file (recursing into inline modules).
pub fn skeleton(items: &[Item]) -> Vec<ModDecl> {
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
                inline: module.content.as_ref().map(|(_, inner)| skeleton(inner)),
            })
        })
        .collect()
}

pub fn build(root_file: &Path, skeletons: &HashMap<PathBuf, Vec<ModDecl>>) -> Tree {
    let mut tree = Tree {
        files: HashMap::new(),
        top_files: BTreeMap::new(),
        top_names: BTreeSet::new(),
    };
    if let Some(decls) = skeletons.get(root_file) {
        let base = root_file.parent().unwrap_or(Path::new("")).to_path_buf();
        tree.files.insert(
            root_file.to_path_buf(),
            FileInfo {
                test: false,
                modpath: Vec::new(),
            },
        );
        walk(decls, &base, &[], false, skeletons, &mut tree);
    }
    tree
}

fn walk(
    decls: &[ModDecl],
    base: &Path,
    modpath: &[String],
    test: bool,
    skeletons: &HashMap<PathBuf, Vec<ModDecl>>,
    tree: &mut Tree,
) {
    for module in decls {
        let name = module.name.clone();
        let test = test || module.test;
        let mut child_path = modpath.to_vec();
        child_path.push(name.clone());
        if modpath.is_empty() {
            tree.top_names.insert(name.clone());
        }
        if let Some(inner) = &module.inline {
            walk(inner, &base.join(&name), &child_path, test, skeletons, tree);
            continue;
        }
        let candidates = match &module.path_attr {
            Some(p) => vec![base.join(p)],
            None => vec![
                base.join(format!("{name}.rs")),
                base.join(&name).join("mod.rs"),
            ],
        };
        let Some(file) = candidates.into_iter().find(|c| skeletons.contains_key(c)) else {
            continue;
        };
        if modpath.is_empty() {
            tree.top_files.insert(name.clone(), file.clone());
        }
        let child_base = if file.file_name().is_some_and(|n| n == "mod.rs") {
            file.parent().unwrap_or(Path::new("")).to_path_buf()
        } else {
            base.join(&name)
        };
        if tree.files.contains_key(&file) {
            continue;
        }
        tree.files.insert(
            file.clone(),
            FileInfo {
                test,
                modpath: child_path.clone(),
            },
        );
        walk(
            &skeletons[&file],
            &child_base,
            &child_path,
            test,
            skeletons,
            tree,
        );
    }
}

/// A file that the tree did not reach is judged by its name: `tests/` directories, `*_tests` / `*_test` names.
pub fn test_by_name(path_in_crate: &str) -> bool {
    let parts: Vec<&str> = path_in_crate.split('/').collect();
    let last = parts.len().saturating_sub(1);
    parts.iter().enumerate().any(|(i, part)| {
        let stem = if i == last {
            part.strip_suffix(".rs").unwrap_or(part)
        } else {
            part
        };
        stem == "tests" || stem.ends_with("_tests") || stem.ends_with("_test")
    })
}
