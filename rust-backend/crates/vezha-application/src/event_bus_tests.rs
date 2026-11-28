use std::time::Duration;

use bytes::Bytes;

use crate::testing::{InMemoryBus, block_on, join2, port_contract_event_bus};
use crate::{BusError, EventBus, Subject, SubjectPattern};

fn subject(text: &str) -> Subject {
    Subject::new(text).unwrap()
}

fn pattern(text: &str) -> SubjectPattern {
    SubjectPattern::new(text).unwrap()
}

#[test]
fn the_double_passes_the_event_bus_contract() {
    let bus = InMemoryBus::new();
    block_on(port_contract_event_bus(&bus, "contract.t1"));
}

#[test]
fn a_publish_with_no_subscriber_is_recorded_and_succeeds() {
    let bus = InMemoryBus::new();
    block_on(bus.publish(&subject("a.b"), Bytes::from_static(b"x"))).unwrap();
    let published = bus.published();
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].subject.as_str(), "a.b");
    assert_eq!(published[0].reply, None);
    assert_eq!(bus.published_on(&pattern("a.*")).len(), 1);
    assert!(bus.published_on(&pattern("z.*")).is_empty());
}

#[test]
fn a_request_with_a_responder_that_stays_silent_times_out_when_the_test_says_so() {
    let bus = InMemoryBus::new();
    block_on(async {
        let mut silent = bus.subscribe(&pattern("rpc")).await.unwrap();
        let rpc = subject("rpc");
        let ask = bus.request(&rpc, Bytes::from_static(b"?"), Duration::from_secs(30));
        let watcher = async {
            // the responder sees the request and never answers; the test then expires it
            let seen = silent.next().await.unwrap();
            assert!(seen.reply.is_some());
            assert_eq!(bus.pending_requests(), 1);
            assert_eq!(bus.expire_requests(), 1);
        };
        let (result, ()) = join2(ask, watcher).await;
        assert_eq!(result, Err(BusError::Timeout));
    });
    assert_eq!(
        bus.pending_requests(),
        0,
        "a finished request leaves nothing behind"
    );
    assert_eq!(bus.request_timeouts(), vec![Duration::from_secs(30)]);
}

#[test]
fn the_first_reply_wins_and_the_inbox_is_removed() {
    let bus = InMemoryBus::new();
    block_on(async {
        let mut responder = bus.subscribe(&pattern("rpc")).await.unwrap();
        let rpc = subject("rpc");
        let ask = bus.request(&rpc, Bytes::new(), Duration::from_secs(1));
        let answer = async {
            let request = responder.next().await.unwrap();
            let reply = request.reply.unwrap();
            bus.publish(&reply, Bytes::from_static(b"first"))
                .await
                .unwrap();
            // a second reply to a finished request is just a message to a subject nobody holds
            bus.publish(&reply, Bytes::from_static(b"second"))
                .await
                .unwrap();
        };
        let (result, ()) = join2(ask, answer).await;
        assert_eq!(result.unwrap().as_ref(), b"first");
        assert_eq!(bus.subscriber_count(), 1, "only the responder is left");
    });
}

#[test]
fn dropping_a_subscription_removes_it() {
    let bus = InMemoryBus::new();
    let sub = block_on(bus.subscribe(&pattern("a.>"))).unwrap();
    assert_eq!(bus.subscriber_count(), 1);
    drop(sub);
    assert_eq!(bus.subscriber_count(), 0);
    // and a request now finds nobody
    let result = block_on(bus.request(&subject("a.b"), Bytes::new(), Duration::from_secs(1)));
    assert_eq!(result, Err(BusError::NoResponders));
}

#[test]
fn a_down_bus_fails_every_call_and_ends_the_subscriptions() {
    let bus = InMemoryBus::new();
    block_on(async {
        let mut sub = bus.subscribe(&pattern("a.>")).await.unwrap();
        bus.set_down(Some("connection refused"));
        assert!(
            sub.next().await.is_none(),
            "the subscription ends with the bus"
        );
        let down = BusError::Down("connection refused".to_string());
        assert_eq!(
            bus.publish(&subject("a.b"), Bytes::new()).await,
            Err(down.clone())
        );
        assert_eq!(
            bus.request(&subject("a.b"), Bytes::new(), Duration::from_secs(1))
                .await,
            Err(down.clone())
        );
        assert_eq!(bus.subscribe(&pattern("a.>")).await.err(), Some(down));
        bus.set_down(None);
        bus.publish(&subject("a.b"), Bytes::new()).await.unwrap();
    });
}

#[test]
fn a_request_in_flight_when_the_bus_goes_down_loses_its_reply() {
    let bus = InMemoryBus::new();
    block_on(async {
        let mut responder = bus.subscribe(&pattern("rpc")).await.unwrap();
        let rpc = subject("rpc");
        let ask = bus.request(&rpc, Bytes::new(), Duration::from_secs(1));
        let cut = async {
            responder.next().await.unwrap();
            bus.set_down(Some("gone"));
        };
        let (result, ()) = join2(ask, cut).await;
        assert_eq!(result, Err(BusError::ReplyLost));
    });
}

#[test]
fn unsubscribe_stops_delivery_and_is_repeatable() {
    let bus = InMemoryBus::new();
    block_on(async {
        let mut sub = bus.subscribe(&pattern("a")).await.unwrap();
        bus.publish(&subject("a"), Bytes::from_static(b"1"))
            .await
            .unwrap();
        sub.unsubscribe().await.unwrap();
        // what was queued before is still readable, then the end
        assert_eq!(sub.next().await.unwrap().payload.as_ref(), b"1");
        assert!(sub.next().await.is_none());
        bus.publish(&subject("a"), Bytes::from_static(b"2"))
            .await
            .unwrap();
        assert!(
            sub.next().await.is_none(),
            "nothing arrives after unsubscribe"
        );
        sub.unsubscribe().await.unwrap();
    });
    assert_eq!(bus.subscriber_count(), 0);
}

#[test]
fn bus_errors_read_as_text() {
    assert_eq!(BusError::NoResponders.to_string(), "no responders");
    assert_eq!(BusError::Down("x".to_string()).to_string(), "bus down: x");
    assert_eq!(
        BusError::NotConfigured.to_string(),
        "no event bus is configured"
    );
}
