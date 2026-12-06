//! VEZHA-35 PG2c-4 (the F-9 of the PG2c-3 QA), plain tier: the READS of the channel store that come before every side effect of their
//! request (`get`, `list`, `deliveries`, and the read that stands before an update, a delete and a test send) answer a connection cut under
//! the statement with the retryable 503 `0x00090001` and `Retry-After: 1`, exactly as every read of a gate does (`repo_read_api_error`);
//! the WRITES keep the fixed 500 (a cut write has an unknown outcome and a retry might do it twice). Every other failure is the same for
//! both mappings. The real-server counterpart (a session terminated while it waits for a lock) is `pg2c4_channel_cut` in the database tier.

use axum::http::StatusCode;
use vezha_application::{ChannelServiceError, ChannelStoreError, RepoError};

use crate::http::notification_channels::{channel_error, channel_read_error};

fn classes() -> Vec<RepoError> {
    vec![
        RepoError::Unavailable("pool full secret_pool_detail".into()),
        RepoError::Overloaded,
        RepoError::LockNotAvailable,
        RepoError::Retryable,
        RepoError::Timeout,
        RepoError::ConnectionLost,
        RepoError::Internal("sqlstate 42703: column \"secret_column\" does not exist".into()),
        RepoError::NotNull {
            column: Some("secret_column".into()),
        },
        RepoError::Reference {
            constraint: Some("secret_constraint".into()),
        },
        RepoError::Conflict {
            constraint: Some("secret_constraint".into()),
        },
    ]
}

fn shape(error: &crate::http::api_error::ApiError) -> (StatusCode, u64, Option<u64>) {
    (error.status, error.code, error.retry_after)
}

#[test]
fn a_cut_connection_under_a_read_of_the_channel_store_is_the_retryable_503_and_under_a_write_the_fixed_500()
 {
    let cut = || ChannelServiceError::Store(ChannelStoreError::Repo(RepoError::ConnectionLost));
    let read = channel_read_error(cut());
    assert_eq!(
        shape(&read),
        (StatusCode::SERVICE_UNAVAILABLE, 0x0009_0001, Some(1)),
        "a read is told to come back"
    );
    let write = channel_error(cut());
    assert_eq!(
        (write.status, write.code, write.retry_after),
        (StatusCode::INTERNAL_SERVER_ERROR, 0x00FF_0002, None),
        "a write keeps the fixed 500"
    );
    assert!(
        !read.message.contains("connection") && !read.message.contains("secret"),
        "no failure text in the body: {}",
        read.message
    );
}

#[test]
fn every_other_failure_of_the_store_has_the_one_answer_for_a_read_and_for_a_write() {
    for class in classes() {
        if matches!(class, RepoError::ConnectionLost) {
            continue;
        }
        let read = channel_read_error(ChannelServiceError::Store(ChannelStoreError::Repo(
            class.clone(),
        )));
        let write = channel_error(ChannelServiceError::Store(ChannelStoreError::Repo(
            class.clone(),
        )));
        assert_eq!(shape(&read), shape(&write), "{class:?}");
        assert_eq!(read.message, write.message, "{class:?}");
    }
    for error in [
        || ChannelServiceError::NotFound,
        || ChannelServiceError::UnknownKind,
        || ChannelServiceError::LimitReached,
        || ChannelServiceError::VersionConflict { current: 3 },
        || ChannelServiceError::Store(ChannelStoreError::UnknownKind),
    ] {
        let (read, write) = (channel_read_error(error()), channel_error(error()));
        assert_eq!(shape(&read), shape(&write));
        assert_eq!(read.message, write.message);
    }
}

/// The calls of the channel service that only READ before any side effect, and those that write.
const READS: [&str; 3] = [".get(", ".list(", ".deliveries("];
const WRITES: [&str; 4] = [".create(", ".update(", ".delete(", ".test_send("];

/// The lines of `source` that map a failure with the wrong function: `map_err(channel_error)` after a read, `map_err(channel_read_error)`
/// after a write. A call is read from the eight lines above its mapping (the builder chains of the handlers are shorter than that).
fn misrouted(source: &str) -> Vec<String> {
    let lines: Vec<&str> = source.lines().collect();
    let mut found = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        let (mapping, wrong): (&str, &[&str]) = if line.contains(".map_err(channel_error)") {
            ("channel_error", &READS)
        } else if line.contains(".map_err(channel_read_error)") {
            ("channel_read_error", &WRITES)
        } else {
            continue;
        };
        let context = lines[at.saturating_sub(8)..at].join("\n");
        // the nearest call above the mapping decides (a chain that starts with a read and ends with a write is read from its end)
        let nearest = READS
            .iter()
            .chain(WRITES.iter())
            .filter_map(|call| context.rfind(call).map(|position| (position, *call)))
            .max_by_key(|(position, _)| *position);
        if let Some((_, call)) = nearest
            && wrong.contains(&call)
        {
            found.push(format!(
                "line {}: `{call}` is mapped with {mapping}",
                at + 1
            ));
        }
    }
    found
}

/// The handlers of the channel routes map a read with `channel_read_error` and a write with `channel_error`: every site, by the text.
#[test]
fn no_read_of_the_channel_store_is_mapped_like_a_write_and_no_write_like_a_read() {
    let source = include_str!("http/notification_channels.rs");
    let production = source
        .split("\n#[cfg(test)]")
        .next()
        .expect("the production text");
    let found = misrouted(production);
    assert!(found.is_empty(), "{found:#?}");
    // the scan sees the sites at all: five reads (main's `list_cluster_notification_deliveries` is the fifth) and four writes
    assert_eq!(
        production.matches(".map_err(channel_read_error)").count(),
        5
    );
    // (the four mappings of the writes are counted by TOKEN in `only_the_four_writes_of_the_channel_service_are_mapped_with_the_write_mapping`:
    // an exact-text count here made a write spelled as a closure look like a missing site)
}

#[test]
fn the_scan_of_the_channel_mappings_is_red_on_the_shapes_it_exists_for() {
    let read_as_write = "let rows = state\n    .channels\n    .list(cluster_id)\n    .await\n    .map_err(channel_error)?;";
    let write_as_read = "let view = state\n    .channels\n    .create(CreateChannel {\n        a: 1,\n    })\n    .await\n    .map_err(channel_read_error)?;";
    let right = "let rows = state\n    .channels\n    .list(cluster_id)\n    .await\n    .map_err(channel_read_error)?;\nlet view = state\n    .channels\n    .delete(id)\n    .await\n    .map_err(channel_error)?;";
    assert_eq!(
        misrouted(read_as_write).len(),
        1,
        "{:?}",
        misrouted(read_as_write)
    );
    assert_eq!(
        misrouted(write_as_read).len(),
        1,
        "{:?}",
        misrouted(write_as_read)
    );
    assert!(misrouted(right).is_empty(), "{:?}", misrouted(right));
}

/// VEZHA-35 PG2c-5 (C-1 of the PG2c-4 QA), a scan of the TOKEN since PG2c-6 (F-7 of the PG2c-5 QA): the scan above knows the NAMES of the
/// reads (`get`, `list`, `deliveries`); a read route added later under another name (main's `list_cluster_notification_deliveries` calls
/// `deliveries_of_cluster`, its list `list_with_last_delivery`) merged silently as the fixed 500 for a cut connection. This scan turns the
/// rule round: only the four WRITES may use `channel_error`; the call above any other use of it, whatever it is called, is reported.
///
/// It looks for the TOKEN `channel_error` (an identifier, not a part of one: `channel_read_error` is another), not for one spelling of
/// the call. The first version (PG2c-5) examined a line only when it held the exact text `.map_err(channel_error)`, so a route written
/// as a closure (`.map_err(|e| channel_error(e))`) or a path (`.map_err(super::notification_channels::channel_error)`) was never looked at
/// and merged as the fixed 500; those spellings are red now (`the_token_scan_is_red_on_a_new_read_under_any_name_and_any_spelling`).
pub(crate) const WRITE_CALLS: [&str; 4] = ["create", "update", "delete", "test_send"];

/// What the scan reports: one line per use of the write mapping that does not stand after one of [`WRITE_CALLS`].
pub(crate) fn uses_of_the_write_mapping_outside_the_writes(source: &str) -> Vec<String> {
    let lines: Vec<&str> = source.lines().collect();
    let mut found = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        let uses = code
            .match_indices("channel_error")
            .filter(|(i, _)| {
                let before = code[..*i].chars().next_back();
                let after = code[*i + "channel_error".len()..].chars().next();
                !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
                    && !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
            })
            .count();
        if uses == 0 || code.contains("fn channel_error(") {
            continue;
        }
        // the handler's text above the use: from its `fn` line (a struct literal of an argument can be longer than any fixed window)
        let start = (0..at)
            .rev()
            .find(|i| lines[*i].trim_start().contains("fn "))
            .unwrap_or(0);
        // the read mapping delegates every error but a cut connection to the write mapping: that use is not a route
        if lines[start].contains("fn channel_read_error(") {
            continue;
        }
        let context = lines[start..at].join("\n");
        let call: String = context
            .rfind(".channels")
            .map(|position| {
                context[position + ".channels".len()..]
                    .trim_start()
                    .strip_prefix('.')
                    .unwrap_or("")
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect()
            })
            .unwrap_or_default();
        if !WRITE_CALLS.contains(&call.as_str()) {
            found.push(format!(
                "line {}: `{call}` is mapped with channel_error but is not one of the writes {WRITE_CALLS:?}",
                at + 1
            ));
        }
    }
    found
}

#[test]
fn only_the_four_writes_of_the_channel_service_are_mapped_with_the_write_mapping() {
    let source = include_str!("http/notification_channels.rs");
    let production = source
        .split("\n#[cfg(test)]")
        .next()
        .expect("the production text");
    let found = uses_of_the_write_mapping_outside_the_writes(production);
    assert!(found.is_empty(), "{found:#?}");
    // the scan sees the sites at all: one use per write (the delegation of the read mapping and the definition are not routes)
    let uses = production
        .lines()
        .filter(|l| !l.trim_start().starts_with("//") && !l.contains("fn channel_error("))
        .filter(|l| {
            l.contains("channel_error")
                && !l.contains("channel_read_error")
                && !l.contains("other => channel_error(other)")
        })
        .count();
    assert_eq!(uses, WRITE_CALLS.len(), "one use per write");
}

#[test]
fn the_token_scan_is_red_on_a_new_read_under_any_name_and_any_spelling() {
    let shape = |call: &str, mapping: &str| {
        format!(
            "async fn route() {{\n    let v = state\n        .channels\n        .{call}(x)\n        .await\n        {mapping}?;\n}}"
        )
    };
    let spellings = [
        ".map_err(channel_error)",
        ".map_err(|e| channel_error(e))",
        ".map_err(super::notification_channels::channel_error)",
        ".map_err(crate::http::notification_channels::channel_error)",
        ".map_err(move |e| { channel_error(e) })",
    ];
    for mapping in spellings {
        for read in [
            "deliveries_of_cluster",
            "list_with_last_delivery",
            "get",
            "some_new_read",
        ] {
            assert_eq!(
                uses_of_the_write_mapping_outside_the_writes(&shape(read, mapping)).len(),
                1,
                "a read `{read}` mapped as `{mapping}` must be reported"
            );
        }
        for write in WRITE_CALLS {
            assert!(
                uses_of_the_write_mapping_outside_the_writes(&shape(write, mapping)).is_empty(),
                "the write `{write}` mapped as `{mapping}` is the rule"
            );
        }
    }
    // the read mapping is not the write mapping (an identifier is matched whole), and a comment is not a use
    assert!(
        uses_of_the_write_mapping_outside_the_writes(&shape(
            "list",
            ".map_err(channel_read_error)"
        ))
        .is_empty()
    );
    assert!(
        uses_of_the_write_mapping_outside_the_writes(
            "async fn route() {\n    state.channels.list(x).await; // not channel_error(e)\n}"
        )
        .is_empty()
    );
    // a use with no call of the channel service above it at all is reported too
    assert_eq!(
        uses_of_the_write_mapping_outside_the_writes(
            "fn orphan() {\n    foo().map_err(channel_error);\n}"
        )
        .len(),
        1
    );
}
