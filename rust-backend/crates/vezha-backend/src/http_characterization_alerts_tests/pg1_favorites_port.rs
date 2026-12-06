//! VEZHA-35 PG1: what the favourites routes answer when the REPOSITORY (the port behind `state.ports.favorites`) fails.
//!
//! The routes used to run their statements on the in-tree pool: a pool that could not hand out a connection answered the pool's 503
//! (`0x00090001`, `Retry-After`), a statement that failed answered a fixed 500 `0x00FF0002` with the route's own text. Now the same
//! answers come from the failures of the port, mapped in ONE place (`repo_api_error`): `RepoError::Unavailable` is the pool's 503, every
//! other class is the fixed 500, and the error's text (the SQLSTATE, a constraint name, a driver message) is for the log, never for the
//! body. The real repository does the rest of the traffic (the suites around this one); here ONE method of it is replaced by a failing
//! one, on the real router over the real database, route by route and error class by error class.
//!
//! PG2a changed two things: the first read of every route is the CLUSTER DIRECTORY's (`state.ports.clusters`), no longer a method of the
//! favourites port, and the 503 is not the pool's alone any more: a lock that could not be taken (`LockNotAvailable`) is the same 503 with
//! `Retry-After: 5`, a unit the database asks to run again (`Retryable`) the same 503 with `Retry-After: 1` (PG1 QA, F-4 and F-5).
//!
//! The one text that differs from before the move, stated: the duplicate check, the insert and the read-back of a create were three
//! statements with three texts (`failed to check duplicate`, `failed to create favorite`, `failed to load favorite`); the port
//! call is one, and its failure is `failed to create favorite`.

use std::sync::Arc;

use axum::http::StatusCode;
use uuid::Uuid;
use vezha_application::{
    ClusterDirectory, CreateOutcome, FavoriteOwnership, NewProcessFavorite, ProcessFavorite,
    ProcessFavorites, RepoError,
};

use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, scalar,
    world_id,
};
use crate::characterization::status_code_text;

const FAVORITES: &str = "/api/clusters/{cluster_id}/process-favorites";
const FAVORITE_BODY: &str =
    r#"{"clusterId":"{cluster_id}","cmdlinePattern":"pg1 port pattern","displayName":"port"}"#;

/// A clusters port that fails every call with `error` (the one method it has).
struct FailingClusters {
    error: RepoError,
}

#[tonic::async_trait]
impl ClusterDirectory for FailingClusters {
    async fn owner(&self, _cluster: Uuid) -> Result<Option<Uuid>, RepoError> {
        Err(self.error.clone())
    }

    // (PG2c-2: the directory's second method fails the same way)
    async fn server_owner(
        &self,
        _server: Uuid,
    ) -> Result<Option<vezha_application::ServerOwner>, RepoError> {
        Err(self.error.clone())
    }
}

/// The real repository with ONE method failing with `error`.
struct Failing {
    inner: Arc<dyn ProcessFavorites>,
    method: &'static str,
    error: RepoError,
}

impl Failing {
    fn fails(&self, method: &str) -> Result<(), RepoError> {
        if self.method == method {
            Err(self.error.clone())
        } else {
            Ok(())
        }
    }
}

#[tonic::async_trait]
impl ProcessFavorites for Failing {
    async fn list(&self, cluster: Uuid) -> Result<Vec<ProcessFavorite>, RepoError> {
        self.fails("list")?;
        self.inner.list(cluster).await
    }

    async fn create(
        &self,
        new: NewProcessFavorite,
        ip: Option<&str>,
    ) -> Result<CreateOutcome, RepoError> {
        self.fails("create")?;
        self.inner.create(new, ip).await
    }

    async fn ownership(&self, favorite: Uuid) -> Result<Option<FavoriteOwnership>, RepoError> {
        self.fails("ownership")?;
        self.inner.ownership(favorite).await
    }

    async fn delete(
        &self,
        favorite: Uuid,
        actor: Uuid,
        ip: Option<&str>,
    ) -> Result<bool, RepoError> {
        self.fails("delete")?;
        self.inner.delete(favorite, actor, ip).await
    }
}

/// The app of `built` with `favorites` as its port: the same state, the router rebuilt over it.
fn with_favorites(built: &mut Built, favorites: Arc<dyn ProcessFavorites>) {
    let mut state = (*built.app.state).clone();
    state.ports = Arc::new(vezha_application::Ports {
        favorites,
        ..(*state.ports).clone()
    });
    let state = Arc::new(state);
    built.app.router = crate::build_router(state.clone(), false);
    built.app.state = state;
}

/// The same, with `clusters` as the clusters port.
fn with_clusters(built: &mut Built, clusters: Arc<dyn ClusterDirectory>) {
    let mut state = (*built.app.state).clone();
    state.ports = Arc::new(vezha_application::Ports {
        clusters,
        ..(*state.ports).clone()
    });
    let state = Arc::new(state);
    built.app.router = crate::build_router(state.clone(), false);
    built.app.state = state;
}

const SECRET: &str = "BOUND-VALUE-OR-SERVER-DETAIL";

/// Every class of failure of the port, as the repository would raise it.
fn every_error() -> Vec<(&'static str, RepoError)> {
    vec![
        (
            "unavailable",
            RepoError::Unavailable(format!("pool exhausted {SECRET}")),
        ),
        ("connection lost", RepoError::ConnectionLost),
        ("overloaded", RepoError::Overloaded),
        ("timeout", RepoError::Timeout),
        ("lock not available", RepoError::LockNotAvailable),
        ("retryable", RepoError::Retryable),
        (
            "conflict",
            RepoError::Conflict {
                constraint: Some(SECRET.into()),
            },
        ),
        (
            "reference",
            RepoError::Reference {
                constraint: Some(SECRET.into()),
            },
        ),
        (
            "not null",
            RepoError::NotNull {
                column: Some(SECRET.into()),
            },
        ),
        (
            "internal",
            RepoError::Internal(format!("sqlstate 22P02 {SECRET}")),
        ),
    ]
}

/// `route -> (the method that fails, the fixed text of the 500)`. `clusters` is the cluster directory (PG2a: the first read of every
/// route left the favourites port), the others are methods of the favourites port.
const ROUTES: [(&str, &str, &str, &str); 6] = [
    ("GET", "list", "clusters", "failed to load cluster"),
    ("GET", "list", "list", "failed to list favorites"),
    ("POST", "create", "clusters", "failed to load cluster"),
    ("POST", "create", "create", "failed to create favorite"),
    ("DELETE", "delete", "ownership", "failed to load favorite"),
    ("DELETE", "delete", "delete", "failed to delete favorite"),
];

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_repository_is_the_pools_503_or_the_fixed_500_on_every_route() {
    assert_clean_environment();
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let favorite = world_id(&built, "favorite_id");
    let before = scalar(
        &built,
        "SELECT (SELECT count(*) FROM process_favorites)::text || '/' || (SELECT count(*) FROM audit_log)::text",
    )
    .await;
    let real = built.app.state.ports.favorites.clone();
    let real_clusters = built.app.state.ports.clusters.clone();

    for (method, route, failing, message) in ROUTES {
        let path = match route {
            "delete" => format!("{FAVORITES}/{favorite}"),
            _ => FAVORITES.to_string(),
        };
        let body = (method == "POST").then_some(FAVORITE_BODY);
        for (name, error) in every_error() {
            if failing == "clusters" {
                with_clusters(
                    &mut built,
                    Arc::new(FailingClusters {
                        error: error.clone(),
                    }),
                );
            } else {
                with_clusters(&mut built, real_clusters.clone());
                with_favorites(
                    &mut built,
                    Arc::new(Failing {
                        inner: real.clone(),
                        method: failing,
                        error: error.clone(),
                    }),
                );
            }
            let response = call(&built, Some(Who::Owner), method, &path, body).await;
            let answer = status_code_text(&response);
            let context = format!(
                "{method} {route}, {failing} fails ({name}): {}",
                response.text()
            );
            assert!(!response.text().contains(SECRET), "{context}");
            // PG2a (F-4, F-5 of the PG1 QA): a call that could not run now and may be repeated is the pool's 503 with a Retry-After
            // (no connection, or a lock that could not be taken: 5 s; the unit the database asks to run again: 1 s); every other
            // failure is the fixed 500 with none
            //
            // PG2c-3 (the F-2 of the PG2c-2 QA): the two READS of these routes that stand before every side effect (the cluster
            // read of the list and the create, the favourite's ownership read of the delete) answer a connection cut under them
            // with the retryable 503 (`Retry-After: 1`); a WRITE (and the list's own read of the favourites, which is no gate) keeps
            // the fixed 500, because its outcome is unknown. A server out of resources (class 53) is the 503 with 5 s on every route.
            let is_gate_read = failing == "clusters" || failing == "ownership";
            let retry_after = match error {
                RepoError::Unavailable(_) | RepoError::LockNotAvailable | RepoError::Overloaded => {
                    Some("5")
                }
                RepoError::Retryable => Some("1"),
                RepoError::ConnectionLost if is_gate_read => Some("1"),
                _ => None,
            };
            match retry_after {
                Some(seconds) => assert_eq!(
                    (answer.0, answer.1.as_str(), response.header("retry-after")),
                    (StatusCode::SERVICE_UNAVAILABLE, "0x00090001", Some(seconds)),
                    "{context}"
                ),
                None => {
                    assert_eq!(
                        (answer.0, answer.1.as_str(), answer.2.as_str()),
                        (StatusCode::INTERNAL_SERVER_ERROR, "0x00FF0002", message),
                        "{context}"
                    );
                    assert_eq!(response.header("retry-after"), None, "{context}");
                }
            }
        }
    }
    // nothing was written by any of the failed calls
    assert_eq!(
        scalar(
            &built,
            "SELECT (SELECT count(*) FROM process_favorites)::text || '/' || (SELECT count(*) FROM audit_log)::text",
        )
        .await,
        before
    );
}

/// The outcomes of the port that are NOT failures: a duplicate is the 409 of the route, a favourite that is not there is the 404,
/// whatever the repository, and the answers do not depend on which implementation sits behind the port.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_duplicate_and_a_missing_favourite_are_the_routes_own_answers() {
    assert_clean_environment();
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let real = built.app.state.ports.favorites.clone();

    struct Scripted {
        inner: Arc<dyn ProcessFavorites>,
        duplicate: bool,
        missing: bool,
    }
    #[tonic::async_trait]
    impl ProcessFavorites for Scripted {
        async fn list(&self, c: Uuid) -> Result<Vec<ProcessFavorite>, RepoError> {
            self.inner.list(c).await
        }
        async fn create(
            &self,
            new: NewProcessFavorite,
            ip: Option<&str>,
        ) -> Result<CreateOutcome, RepoError> {
            if self.duplicate {
                return Ok(CreateOutcome::Duplicate);
            }
            self.inner.create(new, ip).await
        }
        async fn ownership(&self, f: Uuid) -> Result<Option<FavoriteOwnership>, RepoError> {
            if self.missing {
                return Ok(None);
            }
            self.inner.ownership(f).await
        }
        async fn delete(&self, f: Uuid, a: Uuid, ip: Option<&str>) -> Result<bool, RepoError> {
            self.inner.delete(f, a, ip).await
        }
    }

    with_favorites(
        &mut built,
        Arc::new(Scripted {
            inner: real.clone(),
            duplicate: true,
            missing: false,
        }),
    );
    let answer = call(
        &built,
        Some(Who::Owner),
        "POST",
        FAVORITES,
        Some(FAVORITE_BODY),
    )
    .await;
    assert_eq!(
        status_code_text(&answer),
        (
            StatusCode::CONFLICT,
            "0x000F0006".to_string(),
            "duplicate cmdline pattern".to_string()
        ),
        "{}",
        answer.text()
    );

    let favorite = world_id(&built, "favorite_id");
    with_favorites(
        &mut built,
        Arc::new(Scripted {
            inner: real,
            duplicate: false,
            missing: true,
        }),
    );
    let answer = call(
        &built,
        Some(Who::Owner),
        "DELETE",
        &format!("{FAVORITES}/{favorite}"),
        None,
    )
    .await;
    assert_eq!(
        status_code_text(&answer),
        (
            StatusCode::NOT_FOUND,
            "0x000F0008".to_string(),
            "favorite not found".to_string()
        ),
        "{}",
        answer.text()
    );
}
