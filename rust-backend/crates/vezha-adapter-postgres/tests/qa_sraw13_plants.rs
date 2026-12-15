//! VEZHA-29 S-RAW-13 QA: the plants of the dev (12 for the log, 9 for the retention) planted on the REAL adapter instead of the double: each
//! wrapper breaks ONE rule of the port around `PgAuditLog` / `PgAuditRetention`, and the contract suite, run against the real tables, must turn
//! red. The wrapper text is the dev's (`audit_log_tests.rs`, `audit_retention_tests.rs` of the application crate), with the double replaced by
//! the adapter. A plant that survives is a hole in the suite that the adapter's own tests would have to fill. Database tier (`#[ignore]`d).
mod common;

use std::sync::Arc;

use common::NEEDS_DATABASE;
use common::audit_db::{RealAuditFixture, RealRetentionFixture, SwitchableRetention};
use common::favorites_db::FavoritesDb;
use vezha_adapter_postgres::PgAuditLog;
use vezha_application::testing::{port_contract_audit_log, port_contract_audit_retention};

mod log_plants {
    use std::sync::Arc;

    use async_trait::async_trait;
    use uuid::Uuid;
    use vezha_adapter_postgres::PgAuditLog;
    use vezha_application::RepoError;
    use vezha_application::audit_log::{AuditEntry, AuditLog, AuditPage, AuditWindow, PageError};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Plant {
        /// no flaw: the wrapper behaves as the double (the contract must pass it)
        Unbroken,
        /// a write answers Ok and stores nothing (the pipeline that loses rows and says so to nobody)
        OkWithoutStoring,
        /// a write is stored twice
        StoresTwice,
        /// a refused write answers Ok (the caller would never count the loss)
        SwallowsRefusals,
        /// the page comes oldest first
        OldestFirst,
        /// the window ends are exclusive
        ExclusiveEnds,
        /// the total is the length of the page
        TotalIsThePage,
        /// the offset is ignored
        OffsetIgnored,
        /// the actor's e-mail is never read
        NoEmails,
        /// a row without metadata reads as an empty text instead of `{}`
        NoMetadataIsEmptyText,
        /// the age of every row is zero
        AgeIsZero,
        /// metadata that is not JSON is stored anyway (the wrapper hands the double a valid text)
        AcceptsNonJson,
        /// the limit is ignored
        LimitIgnored,
    }

    pub struct Broken {
        pub inner: Arc<PgAuditLog>,
        pub plant: Plant,
    }

    #[async_trait]
    impl AuditLog for Broken {
        async fn append(&self, entry: &AuditEntry) -> Result<(), RepoError> {
            match self.plant {
                Plant::OkWithoutStoring => Ok(()),
                Plant::StoresTwice => {
                    self.inner.append(entry).await?;
                    self.inner.append(entry).await
                }
                Plant::SwallowsRefusals => self.inner.append(entry).await.or(Ok(())),
                Plant::AcceptsNonJson => {
                    let mut valid = entry.clone();
                    if valid.metadata_json.is_some() {
                        valid.metadata_json = Some("{}".to_string());
                    }
                    self.inner.append(&valid).await
                }
                _ => self.inner.append(entry).await,
            }
        }

        async fn page(
            &self,
            cluster_id: Uuid,
            window: &AuditWindow,
            limit: i64,
            offset: i64,
        ) -> Result<AuditPage, PageError> {
            let (limit, offset) = match self.plant {
                Plant::OffsetIgnored => (limit, 0),
                Plant::LimitIgnored => (1000, offset),
                _ => (limit, offset),
            };
            let mut page = self.inner.page(cluster_id, window, limit, offset).await?;
            match self.plant {
                Plant::OldestFirst => page.items.reverse(),
                Plant::ExclusiveEnds => {
                    let strict = *window;
                    page.items.retain(|r| {
                        strict.from.is_none_or(|f| r.created_at > f)
                            && strict.to.is_none_or(|t| r.created_at < t)
                    });
                    page.total = i64::try_from(page.items.len()).unwrap_or(0);
                }
                Plant::TotalIsThePage => page.total = i64::try_from(page.items.len()).unwrap_or(0),
                Plant::NoEmails => page.items.iter_mut().for_each(|r| r.actor_email = None),
                Plant::NoMetadataIsEmptyText => page.items.iter_mut().for_each(|r| {
                    if r.metadata_text == "{}" {
                        r.metadata_text = String::new();
                    }
                }),
                Plant::AgeIsZero => page.items.iter_mut().for_each(|r| r.age_secs = 0),
                _ => {}
            }
            Ok(page)
        }
    }
}

mod ret_plants {
    use std::sync::Arc;

    use super::SwitchableRetention;
    use async_trait::async_trait;
    use vezha_application::audit_retention::{
        AuditRetention, Due, RetentionRun, RowClass, RunBounds,
    };

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Plant {
        Unbroken,
        /// the limit of a batch is multiplied by ten
        IgnoresTheLimit,
        /// the `Mcp` class deletes the ordinary class
        McpDeletesOrdinary,
        /// the cutoff is a day late
        CutoffADayLate,
        /// the count says nothing is due
        CountsNothing,
        /// a failed delete is a batch of nothing
        SwallowsDeleteErrors,
        /// a batch answers one more than it deleted
        CountsOneTooMany,
        /// a session that cannot be opened is an empty session that deletes nothing and fails nothing
        OpenNeverFails,
        /// a batch answers the limit whatever it deleted
        AlwaysAFullBatch,
        /// the session reports no bounds (a run that is not bounded by the database)
        BoundsNotSet,
    }

    pub struct Broken {
        pub inner: Arc<SwitchableRetention>,
        pub plant: Plant,
    }

    struct BrokenRun {
        inner: Box<dyn RetentionRun>,
        pub plant: Plant,
    }

    struct NullRun;

    #[async_trait]
    impl RetentionRun for NullRun {
        async fn count_due(&mut self, _days: i32) -> Result<Due, String> {
            Ok(Due {
                rows: 0,
                oldest: None,
            })
        }
        async fn delete_batch(&mut self, _: RowClass, _: i32, _: i64) -> Result<u64, String> {
            Ok(0)
        }
        async fn bounds(&mut self) -> Result<(String, String), String> {
            Ok(("0".to_string(), "0".to_string()))
        }
    }

    #[async_trait]
    impl AuditRetention for Broken {
        async fn open_run(&self, bounds: RunBounds) -> Result<Box<dyn RetentionRun>, String> {
            match self.inner.open_run(bounds).await {
                Ok(inner) => Ok(Box::new(BrokenRun {
                    inner,
                    plant: self.plant,
                })),
                Err(_) if self.plant == Plant::OpenNeverFails => Ok(Box::new(NullRun)),
                Err(e) => Err(e),
            }
        }
    }

    #[async_trait]
    impl RetentionRun for BrokenRun {
        async fn count_due(&mut self, days: i32) -> Result<Due, String> {
            let mut due = self.inner.count_due(days).await?;
            if self.plant == Plant::CountsNothing {
                due.rows = 0;
                due.oldest = None;
            }
            Ok(due)
        }

        async fn delete_batch(
            &mut self,
            class: RowClass,
            days: i32,
            limit: i64,
        ) -> Result<u64, String> {
            let (class, days, limit) = match self.plant {
                Plant::IgnoresTheLimit => (class, days, limit * 10),
                Plant::McpDeletesOrdinary if class == RowClass::Mcp => {
                    (RowClass::Ordinary, days, limit)
                }
                Plant::CutoffADayLate => (class, days + 1, limit),
                _ => (class, days, limit),
            };
            let result = self.inner.delete_batch(class, days, limit).await;
            match (self.plant, result) {
                (Plant::SwallowsDeleteErrors, Err(_)) => Ok(0),
                (Plant::CountsOneTooMany, Ok(n)) => Ok(n + 1),
                (Plant::AlwaysAFullBatch, Ok(_)) => Ok(u64::try_from(limit).unwrap_or(0)),
                (_, other) => other,
            }
        }

        async fn bounds(&mut self) -> Result<(String, String), String> {
            let bounds = self.inner.bounds().await?;
            if self.plant == Plant::BoundsNotSet {
                return Ok(("0".to_string(), "0".to_string()));
            }
            Ok(bounds)
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa13_the_dev_plants_on_the_real_log_adapter() {
    let _ = NEEDS_DATABASE;
    use log_plants::{Broken, Plant};
    let plants = [
        Plant::Unbroken,
        Plant::OkWithoutStoring,
        Plant::StoresTwice,
        Plant::SwallowsRefusals,
        Plant::OldestFirst,
        Plant::ExclusiveEnds,
        Plant::TotalIsThePage,
        Plant::OffsetIgnored,
        Plant::NoEmails,
        Plant::NoMetadataIsEmptyText,
        Plant::AgeIsZero,
        Plant::AcceptsNonJson,
        Plant::LimitIgnored,
    ];
    let mut survivors = Vec::new();
    for plant in plants {
        let db = FavoritesDb::create().await;
        let port = Arc::new(PgAuditLog::new(db.pool(4)));
        let fixture = RealAuditFixture::connect(db.url()).await;
        let broken = Broken { inner: port, plant };
        let red = tokio::spawn(async move { port_contract_audit_log(&broken, &fixture).await })
            .await
            .is_err();
        eprintln!(
            "QA13-PLANT log {plant:?}: {}",
            if red { "RED (caught)" } else { "green" }
        );
        match (plant, red) {
            (Plant::Unbroken, true) => panic!("the unbroken wrapper must pass"),
            (Plant::Unbroken, false) => {}
            (_, false) => survivors.push(format!("{plant:?}")),
            _ => {}
        }
    }
    assert!(
        survivors.is_empty(),
        "plants that SURVIVED on the real adapter: {survivors:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa13_the_dev_plants_on_the_real_retention_adapter() {
    let _ = NEEDS_DATABASE;
    use ret_plants::{Broken, Plant};
    let plants = [
        Plant::Unbroken,
        Plant::IgnoresTheLimit,
        Plant::McpDeletesOrdinary,
        Plant::CutoffADayLate,
        Plant::CountsNothing,
        Plant::SwallowsDeleteErrors,
        Plant::CountsOneTooMany,
        Plant::OpenNeverFails,
        Plant::AlwaysAFullBatch,
        Plant::BoundsNotSet,
    ];
    let mut survivors = Vec::new();
    for plant in plants {
        let db = FavoritesDb::create().await;
        let (store, unreachable) = SwitchableRetention::new(db.url());
        let fixture = RealRetentionFixture::connect(db.url(), unreachable).await;
        let broken = Broken {
            inner: Arc::new(store),
            plant,
        };
        let red =
            tokio::spawn(async move { port_contract_audit_retention(&broken, &fixture).await })
                .await
                .is_err();
        eprintln!(
            "QA13-PLANT retention {plant:?}: {}",
            if red { "RED (caught)" } else { "green" }
        );
        match (plant, red) {
            (Plant::Unbroken, true) => panic!("the unbroken wrapper must pass"),
            (Plant::Unbroken, false) => {}
            (_, false) => survivors.push(format!("{plant:?}")),
            _ => {}
        }
    }
    assert!(
        survivors.is_empty(),
        "plants that SURVIVED on the real adapter: {survivors:?}"
    );
}
