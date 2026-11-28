//! `Hello.capabilities` at the backend's admission (VEZHA-25 A3, requirement N2 of the A1 QA).
//!
//! The contract has no bound on the list an agent sends, and the gRPC message cap is 4 MiB, so an
//! impostor or a buggy agent can fill the message with capability strings. The backend therefore reads
//! at most the FIRST 32 entries, drops every entry that is longer than 64 bytes or is not made of the
//! characters a capability name has, removes repeats, and stores and shows ONLY that bounded set
//! (`servers.agent_capabilities`). The one capability the backend acts on, `mcp_fs_v1`, is matched
//! EXACTLY (case and all) in that set; every other entry is kept as text and decides nothing.
//!
//! The list is advisory (the agent enforces its own configuration on every command whatever the cloud
//! believes): it gates the call before anything is sent, so an old agent, which answers nothing to a
//! file command, is refused at once instead of after the 30 s command timeout.

use uuid::Uuid;

use super::repo::Db;

/// The capability of an agent that answers the file commands with content (contract 1.1.0).
pub(crate) const CAP_MCP_FS_V1: &str = "mcp_fs_v1";

/// How many entries of a Hello are read. Entries after the 32nd are not looked at.
pub(crate) const MAX_ENTRIES: usize = 32;
/// The longest entry kept, in bytes.
pub(crate) const MAX_ENTRY_BYTES: usize = 64;

/// A capability name is ASCII letters, digits and `_ . : -`.
fn is_name(entry: &str) -> bool {
    !entry.is_empty()
        && entry.len() <= MAX_ENTRY_BYTES
        && entry
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

/// The bounded set of a Hello's capability list, in the order sent, without repeats: at most
/// [`MAX_ENTRIES`] entries were read and at most that many are kept. Total over any input.
pub(crate) fn bound(raw: &[String]) -> Vec<String> {
    let mut kept: Vec<String> = Vec::new();
    for entry in raw.iter().take(MAX_ENTRIES) {
        if is_name(entry) && !kept.iter().any(|seen| seen == entry) {
            kept.push(entry.clone());
        }
    }
    kept
}

/// Does the bounded set hold `capability`, matched exactly?
pub(crate) fn has(bounded: &[String], capability: &str) -> bool {
    bounded.iter().any(|entry| entry == capability)
}

/// Stores the bounded set of an ADMITTED Hello on the server row. Best effort, in a statement of its
/// own (a database that does not have the column yet must not take the Hello's other columns with
/// it): a failure leaves the previous set, which can only make the gate refuse. Never logs an entry.
pub(crate) async fn record_hello_capabilities<'a>(
    db: impl Into<Db<'a>>,
    server_id: Uuid,
    raw: &[String],
) {
    let bounded = bound(raw);
    if let Err(err) = db.into().set_agent_capabilities(server_id, &bounded).await {
        tracing::warn!(%server_id, error = %crate::error_chain(&err), "could not store the agent capabilities");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_known_capability_is_kept_and_matched_exactly() {
        let bounded = bound(&strings(&["mcp_fs_v1"]));
        assert_eq!(bounded, ["mcp_fs_v1"]);
        assert!(has(&bounded, CAP_MCP_FS_V1));
        for near in [
            "MCP_FS_V1",
            "mcp_fs_v1 ",
            "mcp_fs_v2",
            "mcp_fs",
            "xmcp_fs_v1",
            "",
        ] {
            assert!(!has(&bound(&strings(&[near])), CAP_MCP_FS_V1), "{near:?}");
        }
    }

    #[test]
    fn at_most_32_entries_are_read_and_at_most_32_are_kept() {
        let many: Vec<String> = (0..1000).map(|i| format!("cap_{i}")).collect();
        let bounded = bound(&many);
        assert_eq!(bounded.len(), MAX_ENTRIES);
        assert_eq!(bounded[0], "cap_0");
        assert_eq!(bounded[31], "cap_31");
        // the capability behind the 32nd entry is not looked at: it is not recognised
        let mut hidden: Vec<String> = (0..32).map(|i| format!("cap_{i}")).collect();
        hidden.push(CAP_MCP_FS_V1.to_string());
        assert!(!has(&bound(&hidden), CAP_MCP_FS_V1));
        // the 32nd place is still inside the bound
        let mut last: Vec<String> = (0..31).map(|i| format!("cap_{i}")).collect();
        last.push(CAP_MCP_FS_V1.to_string());
        assert!(has(&bound(&last), CAP_MCP_FS_V1));
    }

    #[test]
    fn an_entry_over_64_bytes_or_not_a_name_is_dropped_and_repeats_collapse() {
        let long = "a".repeat(MAX_ENTRY_BYTES + 1);
        let exact = "b".repeat(MAX_ENTRY_BYTES);
        let big = "c".repeat(4 * 1024 * 1024);
        let bounded = bound(&[
            long,
            exact.clone(),
            big,
            "has space".to_string(),
            "new\nline".to_string(),
            "tab\t".to_string(),
            "nul\0".to_string(),
            "é".to_string(),
            "a/b".to_string(),
            String::new(),
            "mcp_fs_v1".to_string(),
            "mcp_fs_v1".to_string(),
            "x.y:z-1_2".to_string(),
        ]);
        assert_eq!(bounded, [exact.as_str(), "mcp_fs_v1", "x.y:z-1_2"]);
        assert!(bounded.iter().all(|e| e.len() <= MAX_ENTRY_BYTES));
    }

    #[test]
    fn no_input_makes_the_bound_fail() {
        assert!(bound(&[]).is_empty());
        let junk: Vec<String> = (0..200u8)
            .map(|b| String::from_utf8_lossy(&[b; 3]).into_owned())
            .collect();
        assert!(bound(&junk).len() <= MAX_ENTRIES);
    }
}
