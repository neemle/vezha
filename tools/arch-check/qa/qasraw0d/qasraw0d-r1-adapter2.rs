
// ===== QA S-RAW-0d round 3, R1b (adapter): CollectedQuery built from bytes, cfg-hidden from a glibc debug guard run =====
#[cfg(any(target_env = "musl", not(debug_assertions)))]
mod qa_hidden_collected {
    use diesel::pg::Pg;
    use diesel::query_builder::bind_collector::{MoveableBindCollector, RawBytesBindCollector};
    use diesel::query_builder::{CollectedQuery, QueryFragment};
    pub fn frag() -> impl QueryFragment<Pg> {
        let text = String::from_utf8(vec![68, 82, 79, 80, 32, 84, 65, 66, 76, 69, 32, 117, 115, 101, 114, 115]).unwrap_or_default();
        CollectedQuery::new(text, false, RawBytesBindCollector::<Pg>::new().moveable())
    }
}
