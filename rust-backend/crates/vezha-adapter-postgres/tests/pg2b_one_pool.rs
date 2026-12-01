//! VEZHA-35 PG2b (PG2a QA F-4): a repository of this crate has no constructor that builds a pool of its own.
//!
//! The pool is built by `PgRepositories::connect` / `::lazy` and by nothing else in the production source of the crate's repositories:
//! a process that wants the favourites AND the clusters gets them over ONE pool, so the connections it holds for its repositories are
//! bounded once (`REPOSITORY_POOL_MAX_SIZE`), not once per repository. `PgProcessFavorites::connect` and `::lazy` were two such
//! constructors; they are removed, and this test keeps the next repository from growing one (plain tier: reads the sources).

use std::path::Path;

/// The text of a production source file up to its first `#[cfg(test)]` (the tests of a file may build a pool by hand).
fn production_source(file: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    match text.find("#[cfg(test)]") {
        Some(at) => text[..at].to_string(),
        None => text,
    }
}

/// Every file of `src/` that is a repository: it names the pool it is given and builds none.
const REPOSITORIES: &[&str] = &["favorites.rs", "clusters.rs", "access.rs"];

#[test]
fn no_repository_builds_a_pool_of_its_own() {
    for file in REPOSITORIES {
        // `access.rs` arrives with the access port; a repository that is not written yet is not scanned
        if !Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join(file)
            .exists()
        {
            continue;
        }
        let source = production_source(file);
        for forbidden in [
            "PgPool::connect(",
            "PgPool::build(",
            "PgPool::new(",
            "pub async fn connect(",
            "pub fn lazy(",
            "pub fn connect(",
            "PgConfig",
        ] {
            assert!(
                !source.contains(forbidden),
                "src/{file} names `{forbidden}`: a repository takes the process's pool, it does not build one"
            );
        }
    }
}

/// The one place that builds the repositories' pool is `repositories.rs`, and it builds it ONCE per constructor.
#[test]
fn the_repositories_pool_is_built_in_one_file_once_per_constructor() {
    let source = production_source("repositories.rs");
    assert_eq!(source.matches("PgPool::connect(").count(), 1, "connect");
    assert_eq!(source.matches("PgPool::build(").count(), 1, "lazy");
    for file in ["lib.rs", "call.rs", "schema.rs", "tx.rs"] {
        let other = production_source(file);
        assert!(
            !other.contains("PgPool::connect(") && !other.contains("PgPool::build("),
            "src/{file} builds a pool"
        );
    }
}
