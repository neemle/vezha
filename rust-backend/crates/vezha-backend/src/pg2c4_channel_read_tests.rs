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
    // the scan sees the sites at all: four reads and four writes
    assert_eq!(
        production.matches(".map_err(channel_read_error)").count(),
        4
    );
    assert_eq!(production.matches(".map_err(channel_error)").count(), 4);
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

/// VEZHA-35 PG2c-5 (C-1 of the PG2c-4 QA): the scan above knows the NAMES of the reads (`get`, `list`, `deliveries`); a read route added
/// later under another name (main's `list_cluster_notification_deliveries` calls `deliveries_of_cluster`, its list `list_with_last_delivery`)
/// merged silently as `map_err(channel_error)`, the fixed 500 for a cut connection. This scan turns the rule round: only the four WRITES may
/// be mapped with `channel_error`; the call above any other mapping with it, whatever it is called, is reported.
const WRITE_CALLS: [&str; 4] = ["create", "update", "delete", "test_send"];

fn mapped_like_a_write_but_not_a_write(source: &str) -> Vec<String> {
    let lines: Vec<&str> = source.lines().collect();
    let mut found = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        if !line.contains(".map_err(channel_error)") {
            continue;
        }
        // the handler's text above the mapping: from its `fn` line (a struct literal of an argument can be longer than any fixed window)
        let start = (0..at)
            .rev()
            .find(|i| {
                let l = lines[*i].trim_start();
                l.starts_with("fn ")
                    || l.starts_with("async fn ")
                    || l.starts_with("pub(crate) fn ")
                    || l.starts_with("pub(crate) async fn ")
            })
            .unwrap_or(0);
        let context = lines[start..at].join("\n");
        let Some(position) = context.rfind(".channels") else {
            found.push(format!(
                "line {}: no call of the channel service above the mapping",
                at + 1
            ));
            continue;
        };
        let call: String = context[position + ".channels".len()..]
            .trim_start()
            .strip_prefix('.')
            .unwrap_or("")
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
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
    let found = mapped_like_a_write_but_not_a_write(production);
    assert!(found.is_empty(), "{found:#?}");
    assert_eq!(
        production.matches(".map_err(channel_error)").count(),
        WRITE_CALLS.len(),
        "the scan sees one mapping per write"
    );
}

#[test]
fn the_scan_by_the_write_names_is_red_on_a_new_read_under_any_name() {
    let new_read = "let rows = state\n    .channels\n    .deliveries_of_cluster(cluster_id, channel, cursor, limit)\n    .await\n    .map_err(channel_error)?;";
    let new_list = "let channels = state\n    .channels\n    .list_with_last_delivery(cluster_id)\n    .await\n    .map_err(channel_error)?;";
    let write = "let view = state\n    .channels\n    .create(CreateChannel {\n        id: 1,\n    })\n    .await\n    .map_err(channel_error)?;";
    assert_eq!(
        mapped_like_a_write_but_not_a_write(new_read).len(),
        1,
        "{:?}",
        mapped_like_a_write_but_not_a_write(new_read)
    );
    assert_eq!(mapped_like_a_write_but_not_a_write(new_list).len(), 1);
    assert!(mapped_like_a_write_but_not_a_write(write).is_empty());
}
