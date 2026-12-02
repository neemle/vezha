//! VEZHA-35 PG2b (PG2a QA F-4): a repository of this crate has no constructor that builds a pool of its own.
//!
//! The pool is built by `PgRepositories::connect` / `::lazy` and by nothing else in the production source of the crate's repositories:
//! a process that wants the favourites AND the clusters gets them over TWO pools (the favourites alone on one, PG2c-1), so the connections it holds are
//! bounded by the two pools (`REPOSITORY_POOL_MAX_SIZE`, `FAVORITES_POOL_MAX_SIZE`), not once per repository. `PgProcessFavorites::connect` and `::lazy` were two such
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
const REPOSITORIES: &[&str] = &[
    "favorites.rs",
    "clusters.rs",
    "access.rs",
    "channels.rs",
    "deliveries.rs",
];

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

/// The one place that builds the repositories' pools is `repositories.rs`, and it builds them per constructor of each of its two
/// holders: `PgRepositories` builds TWO (PG2c-1, the bulkhead: the directory pool and the favourites pool) and, since VEZHA-208 S7b-1,
/// `PgNotificationRepositories` builds ONE (the channel repository and the delivery log, a pool of their own: the bulkhead rule of
/// PG2b QA F-1, the accounting in TESTING.md). A fourth pool, a third holder, or a constructor that builds a second pool, is a change
/// of the design that this test asks the author to make on purpose.
#[test]
fn the_repositories_pools_are_built_in_one_file_three_in_all() {
    let source = production_source("repositories.rs");
    assert_eq!(
        source.matches("PgPool::connect(").count(),
        3,
        "connect: the directory pool, the favourites pool and the notification pool"
    );
    assert_eq!(
        source.matches("PgPool::build(").count(),
        3,
        "lazy: the directory pool, the favourites pool and the notification pool"
    );
    for file in ["lib.rs", "call.rs", "schema.rs", "tx.rs"] {
        let other = production_source(file);
        assert!(
            !other.contains("PgPool::connect(") && !other.contains("PgPool::build("),
            "src/{file} builds a pool"
        );
    }
}

/// THE BULKHEAD of the notification repositories (VEZHA-208 S7b-1), in the text of the one file that decides it: the channel repository
/// and the delivery log (`PgChannels`) are built over the notification pool in `PgNotificationRepositories` and nowhere in
/// `PgRepositories`, whose pools are the directory / access pool and the favourites pool, and the notification pool is two connections.
/// A write that waits for a lock on `notification_deliveries` (the prune, a migration) must not hold a connection a cluster route reads.
#[test]
fn the_channel_repository_is_on_the_notification_pool_and_on_no_other() {
    let source = production_source("repositories.rs");
    let marker = "/// Every repository of the crate";
    let (notification, others) = source
        .split_once(marker)
        .expect("PgNotificationRepositories is declared before PgRepositories");
    assert!(
        notification.contains("PgChannels::new(pool.clone(), registry, cipher)"),
        "the channel repository is built over the notification holder's own pool"
    );
    assert!(
        !others.contains("PgChannels"),
        "PgRepositories must not hold the channel repository: its pools are the access pool and the favourites pool"
    );
    assert!(
        source.contains("NOTIFICATION_POOL_MAX_SIZE: usize = 2;"),
        "the notification pool is two connections (the accounting of TESTING.md counts them)"
    );
}

/// THE BULKHEAD, in the text of the one file that decides it: the favourites repository is on the favourites pool and on nothing else,
/// the cluster directory and the access port are on the directory pool and never on the favourites'. A repository whose writes can
/// wait for a table lock on the pool the access reads use is the coupling of PG2b QA F-1 (a lock on `process_favorites` stopped the
/// access read of every cluster route).
#[test]
fn the_favourites_have_a_pool_of_their_own_and_the_reads_of_the_routes_are_not_on_it() {
    let source = production_source("repositories.rs");
    let squeezed: String = source.split_whitespace().collect();
    for (wanted, why) in [
        (
            "favorites:PgProcessFavorites::new(favorites_pool.clone())",
            "the favourites on the favourites pool",
        ),
        (
            "clusters:PgClusterDirectory::new(directory_pool.clone())",
            "the cluster directory on the directory pool",
        ),
        (
            "access:PgClusterAccess::new(directory_pool.clone())",
            "the access port on the directory pool",
        ),
    ] {
        assert!(
            squeezed.contains(wanted),
            "repositories.rs does not read `{wanted}`: {why}"
        );
    }
    // the constructors name the two pools apart: the first configuration is the directory's
    assert!(
        squeezed.contains("pubfnnew(directory_pool:PgPool,favorites_pool:PgPool)"),
        "PgRepositories::new takes the directory pool and then the favourites pool"
    );
    assert!(
        squeezed.contains("PgPool::build(directory)?,PgPool::build(favorites)?")
            && squeezed
                .contains("PgPool::connect(directory).await?,PgPool::connect(favorites).await?"),
        "lazy and connect build the directory pool from `directory` and the favourites pool from `favorites`"
    );
}
