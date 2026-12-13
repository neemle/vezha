//! (VEZHA-29 S-RAW-3) This file held the 26 statements of the MCP module. They are the `McpStore` port of the application crate
//! (`vezha-application/src/mcp_store.rs`) and its Postgres adapter (`vezha-adapter-postgres/src/mcp_store.rs`); the module declaration
//! `mod repo` is gone and nothing reads this file. It is left empty ONLY because `git rm` of it was refused by the CRR-3 hook in the
//! session that made the move: delete it (`git rm rust-backend/crates/vezha-backend/src/mcp/repo.rs`).
