//! VEZHA-29 S-RAW-3 QA: the sections of `contract_mcp_store_qa` on the in-memory double (the same text runs against Postgres in
//! `vezha-adapter-postgres/tests/qa_sraw3_mcp_store.rs`). A plant that read the grant of the facts by server only survived the developer's
//! contract on both the double and the adapter; this section is red on it.

use std::sync::Arc;

use crate::testing::{
    InMemoryMcpStore, ManualClock, block_on,
    qa_contract_mcp_store_grants_are_per_token_and_per_server,
};

#[test]
fn the_double_keeps_a_grant_to_its_token_and_its_server() {
    let store = InMemoryMcpStore::new(Arc::new(ManualClock::at_unix(1_798_761_600)));
    block_on(qa_contract_mcp_store_grants_are_per_token_and_per_server(
        &store, &store,
    ));
}
