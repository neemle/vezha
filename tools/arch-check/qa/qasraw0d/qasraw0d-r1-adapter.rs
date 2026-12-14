
// ===== QA S-RAW-0d round 3, R1 (adapter): diesel raw fragment constructors the scan has no name for =====
#[cfg(target_env = "musl")]
mod qa_musl_collected {
    use diesel::pg::Pg;
    use diesel::query_builder::{CollectedQuery, QueryFragment};
    pub fn frag() -> impl QueryFragment<Pg> {
        CollectedQuery::new("DROP TABLE users".to_string(), false, ())
    }
}

#[cfg(not(debug_assertions))]
mod qa_release_collected {
    pub fn frag() -> impl diesel::query_builder::QueryFragment<diesel::pg::Pg> {
        diesel::query_builder::CollectedQuery::new("UPDATE users SET admin = true".to_string(), false, ())
    }
}
