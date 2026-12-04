//! VEZHA-36 O6: the contract of the agent directory ports. Like the other suites these are `async fn`s that panic with the line of the
//! contract, use no timer and no runtime of their own, and run unchanged on the double ([`super::InMemoryAgentDirectory`]) and on the
//! local implementation behind a harness that implements [`DirectoryEnd`] (the agents' side: they connect, they send samples, the
//! ingest policy of their streams changes).
//!
//! * [`port_contract_agent_directory`]: the count, the latest sample and the address policy follow the agents that connect, send,
//!   are replaced and go away; one server never shows another's.
//! * [`port_contract_telemetry_viewers`]: the counts of the viewers are per server and per feature, never negative, and a join that
//!   is dropped before it returned (the port's cancel safety clause) leaves the count unchanged.

use std::pin::pin;
use std::task::{Context, Poll, Waker};

use async_trait::async_trait;
use bytes::Bytes;
use uuid::Uuid;

use crate::agent_directory::{AgentDirectory, OnDemandFeature, TelemetryViewers};

/// The agents' side of an [`AgentDirectory`] under test: what a harness over a real hub (or a double) does when the agents act.
#[async_trait]
pub trait DirectoryEnd: Send + Sync {
    /// The agent of `server` connects (a second call for a connected server is a newer stream that replaces the first).
    async fn connect(&self, server: Uuid);
    /// The agent of `server` goes away (its current stream ends).
    async fn disconnect(&self, server: Uuid);
    /// The agent of `server` sends its sample number `n`; returns the bytes the directory must then answer for it (the harness
    /// builds the sample, so it knows the wire form of what the implementation holds).
    async fn report(&self, server: Uuid, n: u64) -> Bytes;
    /// The ingest policy the stream of `server` is told changes: `ignored` is "Ignore, for the reason IP_MISMATCH".
    async fn ignore_for_address(&self, server: Uuid, ignored: bool);
}

/// The reads of the directory over the traffic of `a` and `b`, two servers nobody has connected yet.
pub async fn port_contract_agent_directory(
    directory: &dyn AgentDirectory,
    end: &dyn DirectoryEnd,
    a: Uuid,
    b: Uuid,
) {
    let unknown = Uuid::from_u128(0x0fee_0fee_0fee_0fee_0fee_0fee_0fee_0fee);
    assert_eq!(
        directory.connected_count().await,
        0,
        "directory: nobody is connected at the start"
    );
    assert!(
        directory.latest_telemetry(unknown).await.is_none(),
        "directory: a server nobody holds has no sample"
    );
    assert!(
        !directory.ip_mismatch_ignored(unknown),
        "directory: a server nobody holds is not ignored for its address"
    );

    // connected, nothing sent yet
    end.connect(a).await;
    assert_eq!(directory.connected_count().await, 1, "directory: one agent");
    assert!(
        directory.latest_telemetry(a).await.is_none(),
        "directory: a connected agent that has sent nothing has no sample"
    );
    end.connect(b).await;
    assert_eq!(
        directory.connected_count().await,
        2,
        "directory: two agents"
    );
    // a newer stream of a connected server REPLACES it: still two agents
    end.connect(a).await;
    assert_eq!(
        directory.connected_count().await,
        2,
        "directory: a replacement is not a third agent"
    );

    // samples are per server, the newest wins, reading does not consume
    let first = end.report(a, 1).await;
    assert_eq!(
        directory.latest_telemetry(a).await,
        Some(first.clone()),
        "directory: the sample an agent sent"
    );
    assert_eq!(
        directory.latest_telemetry(a).await,
        Some(first.clone()),
        "directory: a read leaves the sample where it was"
    );
    assert!(
        directory.latest_telemetry(b).await.is_none(),
        "directory: another server's sample is not shown for a server that sent none"
    );
    let second = end.report(a, 2).await;
    assert_ne!(
        first, second,
        "the harness makes a different sample each time"
    );
    assert_eq!(
        directory.latest_telemetry(a).await,
        Some(second.clone()),
        "directory: the newest sample replaces the older one"
    );
    let other = end.report(b, 9).await;
    assert_eq!(directory.latest_telemetry(b).await, Some(other));
    assert_eq!(
        directory.latest_telemetry(a).await,
        Some(second),
        "directory: a sample of b does not touch the sample of a"
    );

    // the address policy of a stream
    assert!(
        !directory.ip_mismatch_ignored(a),
        "directory: not ignored yet"
    );
    end.ignore_for_address(a, true).await;
    assert!(
        directory.ip_mismatch_ignored(a),
        "directory: the stream is ignored for its address"
    );
    assert!(
        !directory.ip_mismatch_ignored(b),
        "directory: the other server's stream is not"
    );
    end.ignore_for_address(a, false).await;
    assert!(
        !directory.ip_mismatch_ignored(a),
        "directory: the next policy that is not IP_MISMATCH clears it"
    );
    end.ignore_for_address(a, true).await;

    // an agent goes away: its sample and its policy go with its stream, the other agent stays
    end.disconnect(a).await;
    assert_eq!(directory.connected_count().await, 1, "directory: one left");
    assert!(
        directory.latest_telemetry(a).await.is_none(),
        "directory: the sample goes with the stream"
    );
    assert!(
        !directory.ip_mismatch_ignored(a),
        "directory: a server with no stream here is not ignored for its address"
    );
    assert!(directory.latest_telemetry(b).await.is_some());
    // (a second end of nothing changes nothing)
    end.disconnect(a).await;
    assert_eq!(directory.connected_count().await, 1);
    // it comes back: a new stream, no sample until it sends one
    end.connect(a).await;
    assert_eq!(directory.connected_count().await, 2);
    assert!(
        directory.latest_telemetry(a).await.is_none(),
        "directory: the sample of the stream that ended does not come back"
    );
    end.disconnect(a).await;
    end.disconnect(b).await;
    assert_eq!(
        directory.connected_count().await,
        0,
        "directory: everybody left"
    );
}

/// The counts of the viewers, for `a` and `b` (two servers nobody watches yet).
pub async fn port_contract_telemetry_viewers(viewers: &dyn TelemetryViewers, a: Uuid, b: Uuid) {
    use OnDemandFeature::{Containers, Processes, Services, WebStats};
    assert_eq!(
        viewers.viewer_joined(a, Processes).await,
        1,
        "viewers: the first viewer"
    );
    assert_eq!(
        viewers.viewer_joined(a, Processes).await,
        2,
        "viewers: the second viewer of the same feature"
    );
    // the features of a server and the servers of a feature are counted apart
    assert_eq!(
        viewers.viewer_joined(a, Services).await,
        1,
        "viewers: the features of one server are counted apart"
    );
    assert_eq!(
        viewers.viewer_joined(b, Processes).await,
        1,
        "viewers: the servers of one feature are counted apart"
    );
    assert_eq!(
        viewers.viewer_joined(a, WebStats).await,
        1,
        "viewers: web stats"
    );
    assert_eq!(
        viewers.viewer_joined(a, Containers).await,
        1,
        "viewers: containers"
    );
    // a leave brings the count down by one
    viewers.viewer_left(a, Processes).await;
    assert_eq!(
        viewers.viewer_joined(a, Processes).await,
        2,
        "viewers: one left, one joined: back to two"
    );
    viewers.viewer_left(a, Processes).await;
    viewers.viewer_left(a, Processes).await;
    // ... to zero, and never below: a leave with nobody there is nothing
    for _ in 0..5 {
        viewers.viewer_left(a, Processes).await;
    }
    assert_eq!(
        viewers.viewer_joined(a, Processes).await,
        1,
        "viewers: the count never goes below zero"
    );
    // the other counts are untouched by all of it
    assert_eq!(
        viewers.viewer_joined(b, Processes).await,
        2,
        "viewers: the leaves of another server do not touch this one"
    );
    assert_eq!(
        viewers.viewer_joined(a, Services).await,
        2,
        "viewers: the leaves of another feature do not touch this one"
    );
    // a feature never joined can be left (nothing there)
    viewers.viewer_left(b, Containers).await;
    assert_eq!(
        viewers.viewer_joined(b, Containers).await,
        1,
        "viewers: a leave of a feature nobody joined is nothing"
    );
    // a join that is dropped before it returned did not happen
    contract_cancelled_join_leaves_the_count(viewers, a, b).await;
}

/// A join of `feature` of `server` that is polled `polls` times with a waker that does nothing and then DROPPED unless it completed
/// (`polls` = 0: dropped before its first poll). `Some(count)` is a join that returned: it happened and the caller holds the viewer.
/// `None` is a cancelled join: it did not happen.
async fn cancelled_join(
    viewers: &dyn TelemetryViewers,
    server: Uuid,
    feature: OnDemandFeature,
    polls: u32,
) -> Option<u32> {
    let mut cx = Context::from_waker(Waker::noop());
    let mut join = pin!(viewers.viewer_joined(server, feature));
    for _ in 0..polls {
        if let Poll::Ready(count) = join.as_mut().poll(&mut cx) {
            return Some(count);
        }
    }
    None
}

/// The cancel safety clause of `TelemetryViewers::viewer_joined` (VEZHA-36 O6c, F-4 of the O6b QA): a join that is dropped before it
/// returned leaves the count exactly as it was. Every implementation of the port must honour it: the ones whose join has await points
/// (the hub's: locks, the wait for room in an agent's channel) take the count before they await and must give it back from the drop,
/// and for the ones that have none it is a property the suite keeps. The join is dropped before its first poll and after one, two and
/// three polls (a join that completes in fewer polls is a join that happened: its viewer is given back here), on a feature that has
/// viewers (`a`, services: two) and on one that has none (`b`, web stats: the first viewer, whose join makes the agent be told to
/// collect it); after each the next join must answer the count it was always going to answer.
async fn contract_cancelled_join_leaves_the_count(
    viewers: &dyn TelemetryViewers,
    a: Uuid,
    b: Uuid,
) {
    use OnDemandFeature::{Services, WebStats};
    for (server, feature, held) in [(a, Services, 2u32), (b, WebStats, 0u32)] {
        for polls in 0..=3 {
            if let Some(count) = cancelled_join(viewers, server, feature, polls).await {
                assert_eq!(
                    count,
                    held + 1,
                    "viewers: a join that returned answers the count after it ({feature:?}, {polls} polls)"
                );
                viewers.viewer_left(server, feature).await;
            }
            assert_eq!(
                viewers.viewer_joined(server, feature).await,
                held + 1,
                "viewers: a join dropped before it returned kept its count ({feature:?}, dropped after {polls} polls): a join that is \
                 dropped did not happen"
            );
            viewers.viewer_left(server, feature).await;
        }
    }
}
