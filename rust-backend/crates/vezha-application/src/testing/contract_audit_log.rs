//! The contract suite of the audit log port (VEZHA-29 S-RAW-13): `port_contract_audit_log(port, fixture)`, the checks every
//! implementation must pass. It runs against the in-memory double in this crate's tests and, unchanged, against the Postgres adapter on a
//! disposable database (the adapter's `tests/audit_log_contract.rs`, database tier): a double and an adapter that disagree on one line are
//! a bug in one of them. The sections are separate functions (`contract_*`), each on a cluster of its own, so a plant that breaks one rule
//! names the section that caught it.
//!
//! The suite needs what a row points at (a cluster: a foreign key; accounts with an e-mail), the means to read what was stored (the port
//! reads through `page`, but the actor type and the exact stored metadata are the fixture's), rows the port cannot write (an MCP token's
//! row), and a way to let time pass (the database's clock cannot be set: the fixture shifts what is stored instead). Those are the
//! [`AuditFixture`], one per implementation.

use async_trait::async_trait;
use uuid::Uuid;

use crate::audit_log::{AuditEntry, AuditLog, AuditWindow};
use crate::repo::RepoError;

/// One stored row as the fixture reads it (the columns the port promises).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredAudit {
    /// `actor_type`.
    pub actor_type: String,
    /// `actor_id`.
    pub actor_id: Uuid,
    /// `action`.
    pub action: String,
    /// `resource_type`.
    pub resource_type: String,
    /// `resource_id`.
    pub resource_id: Option<Uuid>,
    /// `metadata` as text, `None` for NULL.
    pub metadata: Option<String>,
    /// `ip`.
    pub ip: Option<String>,
}

/// What the contract needs from the environment of the implementation under test.
#[async_trait]
pub trait AuditFixture: Send + Sync {
    /// A fresh id (the port has no random source).
    async fn id(&self) -> Uuid;
    /// A cluster, new on every call.
    async fn cluster(&self) -> Uuid;
    /// A live account with `email`, new on every call.
    async fn user(&self, email: &str) -> Uuid;
    /// Deletes the account row.
    async fn remove_user(&self, user: Uuid);
    /// Every row stored for `cluster`, in no particular order.
    async fn stored(&self, cluster: Uuid) -> Vec<StoredAudit>;
    /// Writes a row the port does not write (any actor type), `secs_ago` seconds old.
    async fn insert_row(
        &self,
        cluster: Uuid,
        actor_type: &str,
        actor: Uuid,
        action: &str,
        metadata: Option<&str>,
        secs_ago: i64,
    );
    /// Makes every row of `cluster` with `action` `secs_ago` seconds old.
    async fn shift(&self, cluster: Uuid, action: &str, secs_ago: i64);
    /// Lets enough time pass that two rows written one after the other are not of the same instant.
    async fn tick(&self);
    /// Makes the audit table present or absent.
    async fn set_table_present(&self, present: bool);
    /// Makes every insert into the audit table fail (a planted failure), or stops doing so.
    async fn set_inserts_fail(&self, fail: bool);
}

fn entry(cluster: Uuid, actor: Uuid, action: &str) -> AuditEntry {
    AuditEntry {
        cluster_id: cluster,
        actor_id: actor,
        action: action.to_string(),
        resource_type: "Server".to_string(),
        resource_id: None,
        metadata_json: None,
        ip: None,
    }
}

/// `{"k": "v"}` and `{"k":"v"}` are the same text to a JSON store: spaces outside strings removed.
pub fn compact(json: &str) -> String {
    let mut out = String::new();
    let (mut in_string, mut escaped) = (false, false);
    for c in json.chars() {
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
        } else if c == '"' {
            in_string = true;
            out.push(c);
        } else if !c.is_whitespace() {
            out.push(c);
        }
    }
    out
}

/// Runs every section on `port`.
pub async fn port_contract_audit_log(port: &dyn AuditLog, fx: &dyn AuditFixture) {
    contract_append_stores_exactly_one_row(port, fx).await;
    contract_append_keeps_what_it_is_given(port, fx).await;
    contract_a_refused_row_stores_nothing(port, fx).await;
    contract_the_same_entry_twice_is_two_rows(port, fx).await;
    contract_page_is_newest_first_and_pages(port, fx).await;
    contract_the_window_is_inclusive_and_total_counts_it(port, fx).await;
    contract_a_page_reads_one_cluster(port, fx).await;
    contract_the_actor_email_is_the_accounts(port, fx).await;
    contract_the_stored_form_of_a_row(port, fx).await;
    contract_the_age_of_a_row(port, fx).await;
    contract_a_missing_table_is_an_empty_page_and_a_refused_write(port, fx).await;
    contract_a_failing_store_stores_nothing_and_still_reads(port, fx).await;
}

async fn contract_append_stores_exactly_one_row(port: &dyn AuditLog, fx: &dyn AuditFixture) {
    let cluster = fx.cluster().await;
    let actor = fx.user("one@audit.test").await;
    port.append(&entry(cluster, actor, "TerminalOpen"))
        .await
        .expect("append");
    let stored = fx.stored(cluster).await;
    assert_eq!(stored.len(), 1, "one append is one row");
    assert_eq!(stored[0].action, "TerminalOpen");
    assert_eq!(
        stored[0].actor_type, "User",
        "the actor type is the column's default"
    );
    assert_eq!(stored[0].actor_id, actor);
    assert_eq!(stored[0].resource_type, "Server");
    assert_eq!(stored[0].resource_id, None);
    assert_eq!(stored[0].metadata, None, "no metadata is NULL, not `null`");
    assert_eq!(stored[0].ip, None);
}

async fn contract_append_keeps_what_it_is_given(port: &dyn AuditLog, fx: &dyn AuditFixture) {
    let cluster = fx.cluster().await;
    let actor = fx.user("two@audit.test").await;
    let resource = fx.id().await;
    let mut row = entry(cluster, actor, "ServiceRestart");
    row.resource_id = Some(resource);
    // (the keys are written in the order a JSON store keeps them, shorter first: the contract does not decide an order)
    row.metadata_json = Some(r#"{"n":[1,2,{"x":null}],"service":"nginx.service"}"#.to_string());
    row.ip = Some("203.0.113.7".to_string());
    port.append(&row).await.expect("append");
    let stored = fx.stored(cluster).await;
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].resource_id, Some(resource));
    assert_eq!(
        compact(stored[0].metadata.as_deref().expect("metadata")),
        r#"{"n":[1,2,{"x":null}],"service":"nginx.service"}"#,
        "the metadata is stored as the JSON it was given"
    );
    assert_eq!(stored[0].ip.as_deref(), Some("203.0.113.7"));
    // an empty-string action and a long one are kept whole
    let long = "A".repeat(300);
    let mut row = entry(cluster, actor, &long);
    row.metadata_json = Some("{}".to_string());
    port.append(&row).await.expect("a long action");
    assert!(fx.stored(cluster).await.iter().any(|r| r.action == long));
}

async fn contract_a_refused_row_stores_nothing(port: &dyn AuditLog, fx: &dyn AuditFixture) {
    let cluster = fx.cluster().await;
    let actor = fx.user("three@audit.test").await;
    // metadata that is not JSON
    let mut row = entry(cluster, actor, "NotJson");
    row.metadata_json = Some("{not json".to_string());
    port.append(&row).await.expect_err("text that is not JSON");
    // a cluster that is not there
    let gone = entry(fx.id().await, actor, "NoCluster");
    let error = port.append(&gone).await.expect_err("an unknown cluster");
    assert!(
        matches!(error, RepoError::Reference { .. }),
        "a missing cluster is a reference violation: {error:?}"
    );
    assert!(
        fx.stored(cluster).await.is_empty(),
        "a refused row stores nothing"
    );
}

async fn contract_the_same_entry_twice_is_two_rows(port: &dyn AuditLog, fx: &dyn AuditFixture) {
    let cluster = fx.cluster().await;
    let actor = fx.user("four@audit.test").await;
    let row = entry(cluster, actor, "JoinOtpGenerate");
    port.append(&row).await.expect("first");
    port.append(&row).await.expect("second");
    assert_eq!(
        fx.stored(cluster).await.len(),
        2,
        "no deduplication: two writes, two rows (the caller decides about a retry)"
    );
}

async fn contract_page_is_newest_first_and_pages(port: &dyn AuditLog, fx: &dyn AuditFixture) {
    let cluster = fx.cluster().await;
    let actor = fx.user("five@audit.test").await;
    for n in 0..5 {
        port.append(&entry(cluster, actor, &format!("A{n}")))
            .await
            .expect("append");
        fx.tick().await;
    }
    let all = port
        .page(cluster, &AuditWindow::default(), 50, 0)
        .await
        .expect("page");
    assert_eq!(all.total, 5);
    let actions: Vec<&str> = all.items.iter().map(|r| r.action.as_str()).collect();
    assert_eq!(actions, ["A4", "A3", "A2", "A1", "A0"], "newest first");
    let second = port
        .page(cluster, &AuditWindow::default(), 2, 2)
        .await
        .expect("page 2");
    assert_eq!(second.total, 5, "the total is the window's, not the page's");
    let actions: Vec<&str> = second.items.iter().map(|r| r.action.as_str()).collect();
    assert_eq!(actions, ["A2", "A1"], "offset and limit");
    let past = port
        .page(cluster, &AuditWindow::default(), 2, 10)
        .await
        .expect("past the end");
    assert_eq!((past.total, past.items.len()), (5, 0));
    let none = port
        .page(cluster, &AuditWindow::default(), 0, 0)
        .await
        .expect("limit 0");
    assert_eq!((none.total, none.items.len()), (5, 0));
}

async fn contract_the_window_is_inclusive_and_total_counts_it(
    port: &dyn AuditLog,
    fx: &dyn AuditFixture,
) {
    let cluster = fx.cluster().await;
    let actor = fx.user("six@audit.test").await;
    for n in 0..4 {
        port.append(&entry(cluster, actor, &format!("W{n}")))
            .await
            .expect("append");
        fx.tick().await;
    }
    let all = port
        .page(cluster, &AuditWindow::default(), 50, 0)
        .await
        .expect("page");
    let at: Vec<_> = all
        .items
        .iter()
        .map(|r| (r.action.clone(), r.created_at))
        .collect();
    assert_eq!(at.len(), 4);
    // newest first: W3, W2, W1, W0. A window from W2's instant to W1's instant holds exactly those two, both ends included.
    let (w2, w1) = (at[1].1, at[2].1);
    assert!(w2 > w1, "the rows are of different instants");
    let window = AuditWindow {
        from: Some(w1),
        to: Some(w2),
    };
    let inside = port.page(cluster, &window, 50, 0).await.expect("window");
    let actions: Vec<&str> = inside.items.iter().map(|r| r.action.as_str()).collect();
    assert_eq!(actions, ["W2", "W1"], "both ends are inclusive");
    assert_eq!(inside.total, 2);
    // only a lower bound, only an upper bound
    let from_only = port
        .page(
            cluster,
            &AuditWindow {
                from: Some(w2),
                to: None,
            },
            50,
            0,
        )
        .await
        .expect("from");
    assert_eq!(from_only.total, 2, "W3 and W2");
    let to_only = port
        .page(
            cluster,
            &AuditWindow {
                from: None,
                to: Some(w1),
            },
            50,
            0,
        )
        .await
        .expect("to");
    assert_eq!(to_only.total, 2, "W1 and W0");
    // the total counts the window, not the page
    let paged = port.page(cluster, &window, 1, 0).await.expect("paged");
    assert_eq!((paged.total, paged.items.len()), (2, 1));
    // an empty window (from after to)
    let empty = port
        .page(
            cluster,
            &AuditWindow {
                from: Some(w2),
                to: Some(w1),
            },
            50,
            0,
        )
        .await
        .expect("empty");
    assert_eq!((empty.total, empty.items.len()), (0, 0));
}

async fn contract_a_page_reads_one_cluster(port: &dyn AuditLog, fx: &dyn AuditFixture) {
    let (one, other) = (fx.cluster().await, fx.cluster().await);
    let actor = fx.user("seven@audit.test").await;
    port.append(&entry(one, actor, "InOne")).await.expect("one");
    port.append(&entry(other, actor, "InOther"))
        .await
        .expect("other");
    let page = port
        .page(one, &AuditWindow::default(), 50, 0)
        .await
        .expect("page");
    assert_eq!(page.total, 1);
    assert_eq!(page.items[0].action, "InOne");
    let unknown = port
        .page(fx.id().await, &AuditWindow::default(), 50, 0)
        .await
        .expect("a cluster without rows is an empty page, not an error");
    assert_eq!((unknown.total, unknown.items.len()), (0, 0));
}

async fn contract_the_actor_email_is_the_accounts(port: &dyn AuditLog, fx: &dyn AuditFixture) {
    let cluster = fx.cluster().await;
    let known = fx.user("known@audit.test").await;
    let gone = fx.user("gone@audit.test").await;
    let ghost = fx.id().await;
    for (actor, action) in [(known, "ByKnown"), (gone, "ByGone"), (ghost, "ByGhost")] {
        port.append(&entry(cluster, actor, action))
            .await
            .expect("append");
        fx.tick().await;
    }
    fx.remove_user(gone).await;
    let page = port
        .page(cluster, &AuditWindow::default(), 50, 0)
        .await
        .expect("page");
    let email = |action: &str| {
        page.items
            .iter()
            .find(|r| r.action == action)
            .unwrap_or_else(|| panic!("{action}"))
            .actor_email
            .clone()
    };
    assert_eq!(email("ByKnown").as_deref(), Some("known@audit.test"));
    assert_eq!(
        email("ByGone"),
        None,
        "an account that is gone has no e-mail"
    );
    assert_eq!(
        email("ByGhost"),
        None,
        "an actor that is no account has no e-mail"
    );
    // the join never multiplies a row
    assert_eq!(page.total, 3);
    assert_eq!(page.items.len(), 3);
    // an MCP token's row carries the minting user's id and its own actor type
    fx.insert_row(
        cluster,
        "McpToken",
        known,
        "McpCall",
        Some(r#"{"status":"ok"}"#),
        30,
    )
    .await;
    let page = port
        .page(cluster, &AuditWindow::default(), 50, 0)
        .await
        .expect("page");
    let call = page
        .items
        .iter()
        .find(|r| r.action == "McpCall")
        .expect("the token's row");
    assert_eq!(call.actor_type, "McpToken");
    assert_eq!(call.actor_id, known);
    assert_eq!(call.actor_email.as_deref(), Some("known@audit.test"));
}

async fn contract_the_stored_form_of_a_row(port: &dyn AuditLog, fx: &dyn AuditFixture) {
    let cluster = fx.cluster().await;
    let actor = fx.user("eight@audit.test").await;
    let resource = fx.id().await;
    // no metadata reads as `{}`, a row's metadata as the JSON text it holds
    let mut bare = entry(cluster, actor, "Bare");
    bare.resource_id = Some(resource);
    port.append(&bare).await.expect("bare");
    fx.tick().await;
    let mut full = entry(cluster, actor, "Full");
    full.metadata_json = Some(r#"{"a":"é \"q\"","b":12345678901234567890}"#.to_string());
    full.ip = Some("::1".to_string());
    port.append(&full).await.expect("full");
    let page = port
        .page(cluster, &AuditWindow::default(), 50, 0)
        .await
        .expect("page");
    let bare = page
        .items
        .iter()
        .find(|r| r.action == "Bare")
        .expect("bare");
    assert_eq!(
        bare.metadata_text, "{}",
        "a row with no metadata reads as `{{}}`"
    );
    assert_eq!(bare.resource_id, Some(resource));
    assert_eq!(bare.ip, None);
    assert_eq!(bare.actor_type, "User");
    assert_eq!(bare.resource_type, "Server");
    let full = page
        .items
        .iter()
        .find(|r| r.action == "Full")
        .expect("full");
    assert_eq!(
        compact(&full.metadata_text),
        r#"{"a":"é \"q\"","b":12345678901234567890}"#
    );
    assert_eq!(full.ip.as_deref(), Some("::1"));
    // every row has its own id
    assert_ne!(bare.id, full.id);
}

async fn contract_the_age_of_a_row(port: &dyn AuditLog, fx: &dyn AuditFixture) {
    let cluster = fx.cluster().await;
    let actor = fx.user("nine@audit.test").await;
    port.append(&entry(cluster, actor, "Old"))
        .await
        .expect("old");
    fx.tick().await;
    port.append(&entry(cluster, actor, "New"))
        .await
        .expect("new");
    fx.shift(cluster, "Old", 7_200).await;
    let page = port
        .page(cluster, &AuditWindow::default(), 50, 0)
        .await
        .expect("page");
    let age = |action: &str| {
        page.items
            .iter()
            .find(|r| r.action == action)
            .unwrap_or_else(|| panic!("{action}"))
            .age_secs
    };
    assert!(
        (7_200..=7_203).contains(&age("Old")),
        "two hours old: {}",
        age("Old")
    );
    assert!(
        (0..=3).contains(&age("New")),
        "just written: {}",
        age("New")
    );
    // newest first by the stored instant: the shifted row is the older one now
    assert_eq!(page.items[0].action, "New");
    assert_eq!(page.items[1].action, "Old");
}

async fn contract_a_missing_table_is_an_empty_page_and_a_refused_write(
    port: &dyn AuditLog,
    fx: &dyn AuditFixture,
) {
    let cluster = fx.cluster().await;
    let actor = fx.user("ten@audit.test").await;
    port.append(&entry(cluster, actor, "Before"))
        .await
        .expect("before");
    fx.set_table_present(false).await;
    let page = port
        .page(cluster, &AuditWindow::default(), 50, 0)
        .await
        .expect("a missing table is an empty page");
    assert_eq!((page.total, page.items.len()), (0, 0));
    port.append(&entry(cluster, actor, "During"))
        .await
        .expect_err("a write to a missing table is refused");
    fx.set_table_present(true).await;
    let stored = fx.stored(cluster).await;
    assert_eq!(
        stored.iter().map(|r| r.action.as_str()).collect::<Vec<_>>(),
        ["Before"],
        "the refused write left nothing behind"
    );
}

async fn contract_a_failing_store_stores_nothing_and_still_reads(
    port: &dyn AuditLog,
    fx: &dyn AuditFixture,
) {
    let cluster = fx.cluster().await;
    let actor = fx.user("eleven@audit.test").await;
    port.append(&entry(cluster, actor, "Kept"))
        .await
        .expect("kept");
    fx.set_inserts_fail(true).await;
    port.append(&entry(cluster, actor, "Refused"))
        .await
        .expect_err("a failing insert is an error, never an Ok");
    let page = port
        .page(cluster, &AuditWindow::default(), 50, 0)
        .await
        .expect("reads are not affected");
    assert_eq!(page.total, 1);
    fx.set_inserts_fail(false).await;
    port.append(&entry(cluster, actor, "After"))
        .await
        .expect("after");
    let actions: Vec<String> = fx
        .stored(cluster)
        .await
        .into_iter()
        .map(|r| r.action)
        .collect();
    assert_eq!(
        actions.len(),
        2,
        "{actions:?}: the failed write left no row"
    );
    assert!(!actions.iter().any(|a| a == "Refused"));
}
