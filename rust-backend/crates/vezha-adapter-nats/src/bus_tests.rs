//! The parts of the bus that need no server, over a scripted message source: the skip of a message the port cannot represent
//! (F8), the seal policy, the wait of a request and its absolute deadline, the end of a subscription. The whole bus runs against
//! a real NATS server in `tests/real_nats.rs`.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::time::Instant;
use vezha_application::{BusError, Sealer, Subject, Subjects, Subscription};

use crate::bus::{
    BusCounters, Intake, MessageSource, NatsSubscription, RawMessage, ReplyStep, await_reply,
};

const SERVER: &str = "11111111-2222-3333-4444-555555555555";

fn raw(subject: &str, reply: Option<&str>, payload: &[u8]) -> RawMessage {
    RawMessage {
        subject: subject.to_string(),
        reply: reply.map(str::to_string),
        payload: Bytes::copy_from_slice(payload),
        status: None,
    }
}

fn status(code: u16, subject: &str, payload: &[u8]) -> RawMessage {
    RawMessage {
        status: Some(code),
        ..raw(subject, None, payload)
    }
}

/// One step of a scripted source.
enum Step {
    Message(RawMessage),
    /// Let this long pass (the paused clock jumps) before the next step.
    Pause(Duration),
    /// The source ends here.
    End,
    /// The source fails to unsubscribe.
    FailUnsubscribe,
    /// Nothing more comes and the source has not ended: a quiet subject, waited on for ever (only a deadline ends it). A script
    /// that is polled PAST its last step without saying so is a defect of the code under test: it panics instead of hanging.
    Silence,
}

struct Script {
    steps: VecDeque<Step>,
    unsubscribed: Arc<Mutex<u32>>,
    fail_unsubscribe: bool,
    ended: bool,
}

impl Script {
    fn new(steps: Vec<Step>) -> (Self, Arc<Mutex<u32>>) {
        let unsubscribed = Arc::new(Mutex::new(0));
        (
            Self {
                steps: steps.into(),
                unsubscribed: unsubscribed.clone(),
                fail_unsubscribe: false,
                ended: false,
            },
            unsubscribed,
        )
    }
}

#[async_trait]
impl MessageSource for Script {
    async fn next(&mut self) -> Option<RawMessage> {
        if self.ended {
            return None;
        }
        loop {
            match self.steps.pop_front() {
                Some(Step::Message(raw)) => return Some(raw),
                Some(Step::Pause(d)) => tokio::time::sleep(d).await,
                Some(Step::End) => {
                    self.ended = true;
                    return None;
                }
                Some(Step::FailUnsubscribe) => self.fail_unsubscribe = true,
                Some(Step::Silence) => std::future::pending::<()>().await,
                None => panic!(
                    "the scripted source was polled past its last step: the code under test asked for a message nobody scripted"
                ),
            }
        }
    }

    async fn unsubscribe(&mut self) -> Result<(), BusError> {
        *self.unsubscribed.lock().unwrap() += 1;
        if self.fail_unsubscribe {
            Err(BusError::Down("failed to send unsubscribe".to_string()))
        } else {
            Ok(())
        }
    }
}

/// A sealer with a visible format: `S<subject>|<reply>|` in front of the payload. It records what it was asked.
#[derive(Default)]
struct TestSealer {
    calls: Mutex<Vec<String>>,
}

impl TestSealer {
    fn prefix(subject: &Subject, reply: Option<&Subject>) -> Vec<u8> {
        format!(
            "S{}|{}|",
            subject.as_str(),
            reply.map_or("-", |r| r.as_str())
        )
        .into_bytes()
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl Sealer for TestSealer {
    fn seal(&self, subject: &Subject, reply: Option<&Subject>, payload: Bytes) -> Bytes {
        self.calls
            .lock()
            .unwrap()
            .push(format!("seal {}", subject.as_str()));
        let mut wire = Self::prefix(subject, reply);
        wire.extend_from_slice(&payload);
        Bytes::from(wire)
    }

    fn open(&self, subject: &Subject, reply: Option<&Subject>, wire: Bytes) -> Option<Bytes> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("open {}", subject.as_str()));
        let prefix = Self::prefix(subject, reply);
        wire.strip_prefix(prefix.as_slice())
            .map(Bytes::copy_from_slice)
    }
}

fn keyed() -> (Arc<Intake>, Arc<TestSealer>) {
    let sealer = Arc::new(TestSealer::default());
    (Arc::new(Intake::new(Some(sealer.clone()))), sealer)
}

fn plain() -> Arc<Intake> {
    Arc::new(Intake::new(None))
}

fn subscription(steps: Vec<Step>, intake: &Arc<Intake>) -> (NatsSubscription, Arc<Mutex<u32>>) {
    let (script, unsubscribed) = Script::new(steps);
    (
        NatsSubscription::new(Box::new(script), intake.clone()),
        unsubscribed,
    )
}

fn id() -> uuid::Uuid {
    uuid::Uuid::parse_str(SERVER).unwrap()
}

// ---- F8: a message the port cannot represent is skipped, never the end of the stream

#[tokio::test]
async fn a_message_on_a_subject_the_port_refuses_is_skipped_and_counted_and_the_loop_goes_on() {
    let intake = plain();
    let (mut sub, _) = subscription(
        vec![
            // the four the O0 QA published to a real NATS 2 and saw delivered to an `x.>` subscriber
            Step::Message(raw("x.a.>", None, b"1")),
            Step::Message(raw("x.a.*", None, b"2")),
            Step::Message(raw("x.a.b*", None, b"3")),
            Step::Message(raw("x.a.>b", None, b"4")),
            // and the other shapes Subject::new refuses
            Step::Message(raw("x..b", None, b"5")),
            Step::Message(raw("x.a b", None, b"6")),
            Step::Message(raw("x.a.", None, b"7")),
            Step::Message(raw("x.good", None, b"ok")),
        ],
        &intake,
    );
    let got = sub
        .next()
        .await
        .expect("the valid message after seven bad ones is delivered");
    assert_eq!(
        (got.subject.as_str(), got.payload.as_ref()),
        ("x.good", &b"ok"[..])
    );
    assert_eq!(
        intake.counters(),
        BusCounters {
            skipped_malformed: 7,
            dropped_unopened: 0,
            slow_consumers: 0,
            dropped_down: 0
        }
    );
}

#[tokio::test]
async fn a_reply_subject_the_port_refuses_skips_the_message_and_does_not_turn_a_request_into_a_publish()
 {
    let intake = plain();
    let (mut sub, _) = subscription(
        vec![
            Step::Message(raw("x.req", Some("_INBOX.a.>"), b"bad reply")),
            Step::Message(raw("x.req", Some("_INBOX.ok"), b"good")),
        ],
        &intake,
    );
    let got = sub.next().await.unwrap();
    assert_eq!(got.payload.as_ref(), b"good");
    assert_eq!(got.reply.as_ref().map(|r| r.as_str()), Some("_INBOX.ok"));
    assert_eq!(intake.counters().skipped_malformed, 1);
}

#[tokio::test]
async fn only_the_end_of_the_source_ends_a_subscription_and_a_flood_of_bad_messages_does_not() {
    let intake = plain();
    let mut steps: Vec<Step> = (0..10_000)
        .map(|n| Step::Message(raw("x.a.>", None, n.to_string().as_bytes())))
        .collect();
    steps.push(Step::End);
    let (mut sub, _) = subscription(steps, &intake);
    assert!(sub.next().await.is_none(), "the source ended");
    assert_eq!(intake.counters().skipped_malformed, 10_000);
    assert!(sub.next().await.is_none(), "and it stays ended");
}

// ---- the seal policy

#[tokio::test]
async fn a_plain_subject_is_delivered_untouched_and_the_sealer_is_never_asked() {
    let (intake, sealer) = keyed();
    let subject = Subjects::telemetry_accepted();
    let (mut sub, _) = subscription(
        vec![Step::Message(raw(
            subject.as_str(),
            None,
            b"{\"raw\":true}",
        ))],
        &intake,
    );
    let got = sub.next().await.unwrap();
    assert_eq!(got.payload.as_ref(), b"{\"raw\":true}");
    assert!(sealer.calls().is_empty());
    assert_eq!(
        intake
            .seal(&subject, None, Bytes::from_static(b"x"))
            .as_ref(),
        b"x"
    );
    assert!(
        sealer.calls().is_empty(),
        "a plain subject is not sealed on publish either"
    );
}

#[tokio::test]
async fn a_sealed_subject_is_opened_with_its_reply_subject_and_a_message_that_does_not_open_is_dropped_and_counted()
 {
    let (intake, sealer) = keyed();
    let cmd = Subjects::cmd(id());
    let reply = Subject::new("_INBOX.r1").unwrap();
    let good = TestSealer::prefix(&cmd, Some(&reply));
    let mut good_wire = good.clone();
    good_wire.extend_from_slice(b"{\"command_type\":1}");
    let (mut sub, _) = subscription(
        vec![
            // unsigned
            Step::Message(raw(
                cmd.as_str(),
                Some("_INBOX.r1"),
                b"{\"command_type\":1}",
            )),
            // signed, but for another reply subject (a redirected command)
            Step::Message(raw(cmd.as_str(), Some("_INBOX.elsewhere"), &good_wire)),
            // the real one
            Step::Message(raw(cmd.as_str(), Some("_INBOX.r1"), &good_wire)),
        ],
        &intake,
    );
    let got = sub.next().await.unwrap();
    assert_eq!(
        got.payload.as_ref(),
        b"{\"command_type\":1}",
        "the seal is removed"
    );
    assert_eq!(got.reply.as_ref().map(|r| r.as_str()), Some("_INBOX.r1"));
    assert_eq!(intake.counters().dropped_unopened, 2);
    assert_eq!(sealer.calls().len(), 3);
}

/// F6 of the O1b QA (VEZHA-36 O1b integration), `O1b DIFFERENCE`, the STRICTER DROP: the bus opens every sealed message together with
/// the reply subject it arrived with. The old subscribe sites called `nats_auth::open(subject, payload)` with no reply subject at all, so
/// a message that was sealed WITHOUT a reply subject (every sealed publish except a command request: config, tunnel, tunnel-out and
/// tunnel-mode) and then arrived WITH one (a peer or a server that adds a reply subject: nothing in the system publishes these subjects
/// with a reply) used to be opened and is now dropped and counted. Harmless today, written down so that it is a decision and not a surprise.
#[tokio::test]
async fn a_message_sealed_without_a_reply_subject_that_arrives_with_one_is_dropped_and_counted_on_every_sealed_family()
 {
    let sealed: [(&str, Subject); 5] = [
        ("config", Subjects::config(id())),
        (
            "tunnel (to the agent)",
            Subjects::tunnel_to_agent(id(), "s1", "terminal-data").unwrap(),
        ),
        (
            "tunnel-out",
            Subjects::tunnel_out("s1", "terminal-data", id()).unwrap(),
        ),
        ("tunnel-mode", Subjects::tunnel_mode("s1", id()).unwrap()),
        ("cmd", Subjects::cmd(id())),
    ];
    for (family, subject) in sealed {
        let (intake, _) = keyed();
        let mut sealed_without = TestSealer::prefix(&subject, None);
        sealed_without.extend_from_slice(b"payload");
        let (mut sub, _) = subscription(
            vec![
                // sealed with no reply subject, delivered WITH one: dropped (the stricter drop)
                Step::Message(raw(subject.as_str(), Some("_INBOX.added"), &sealed_without)),
                // the same bytes as the publisher sent them (no reply subject): opens
                Step::Message(raw(subject.as_str(), None, &sealed_without)),
                Step::End,
            ],
            &intake,
        );
        let got = sub
            .next()
            .await
            .unwrap_or_else(|| panic!("{family}: the message as published did not open"));
        assert_eq!(got.payload.as_ref(), b"payload", "{family}");
        assert_eq!(got.reply, None, "{family}");
        assert!(sub.next().await.is_none(), "{family}: nothing else");
        assert_eq!(
            intake.counters().dropped_unopened,
            1,
            "{family}: the one that arrived with a reply subject it was not sealed with was dropped and counted"
        );
    }
}

#[tokio::test]
async fn a_subject_of_a_sealed_family_with_an_unexpected_shape_is_opened_too() {
    let (intake, sealer) = keyed();
    let odd = format!("vezha.tunnel.{SERVER}.something-else");
    let (mut sub, _) = subscription(
        vec![
            Step::Message(raw(&odd, None, b"raw junk from a peer")),
            Step::Message(raw("vezha.cmd", None, b"short")),
            Step::End,
        ],
        &intake,
    );
    assert!(sub.next().await.is_none(), "both dropped, then the end");
    assert_eq!(intake.counters().dropped_unopened, 2);
    assert_eq!(
        sealer.calls(),
        [format!("open {odd}"), "open vezha.cmd".to_string()]
    );
}

#[test]
fn publish_seals_the_sealed_kinds_with_their_reply_and_leaves_the_plain_kinds_alone() {
    let (intake, sealer) = keyed();
    let cmd = Subjects::cmd(id());
    let inbox = Subject::new("_INBOX.abc").unwrap();
    let sealed = intake.seal(&cmd, Some(&inbox), Bytes::from_static(b"p"));
    assert_eq!(
        sealed.as_ref(),
        format!("S{}|_INBOX.abc|p", cmd.as_str()).as_bytes()
    );
    // an answer to a request goes to an inbox: sealed for that subject, no reply of its own
    let answer = intake.seal(&inbox, None, Bytes::from_static(b"a"));
    assert_eq!(answer.as_ref(), b"S_INBOX.abc|-|a");
    for plain in [
        Subjects::telemetry_accepted(),
        Subjects::alert_rules_changed(),
        Subjects::presence(),
        Subjects::incident_started(),
        Subjects::incident_resolved(),
        Subjects::notification_request(),
    ] {
        assert_eq!(
            intake.seal(&plain, None, Bytes::from_static(b"q")).as_ref(),
            b"q",
            "{plain}"
        );
    }
    for sealed_kind in [
        Subjects::config(id()),
        Subjects::tunnel_to_agent(id(), "s", "start-terminal").unwrap(),
        Subjects::tunnel_out("s", "terminal-data", id()).unwrap(),
        Subjects::tunnel_mode("s", id()).unwrap(),
    ] {
        let wire = intake.seal(&sealed_kind, None, Bytes::from_static(b"q"));
        assert_ne!(wire.as_ref(), b"q", "{sealed_kind} is sealed");
    }
    assert_eq!(sealer.calls().len(), 6);
}

#[tokio::test]
async fn a_bus_with_no_sealer_leaves_every_payload_alone_the_sealed_kinds_included() {
    let intake = plain();
    let cmd = Subjects::cmd(id());
    assert_eq!(
        intake.seal(&cmd, None, Bytes::from_static(b"p")).as_ref(),
        b"p"
    );
    let (mut sub, _) = subscription(
        vec![Step::Message(raw(
            cmd.as_str(),
            None,
            b"envelope-looking bytes",
        ))],
        &intake,
    );
    assert_eq!(
        sub.next().await.unwrap().payload.as_ref(),
        b"envelope-looking bytes"
    );
    assert_eq!(intake.counters(), BusCounters::default());
}

// ---- the end of a subscription

#[tokio::test]
async fn an_unsubscribed_subscription_yields_none_even_with_messages_buffered_and_unsubscribes_once_at_the_source()
 {
    let intake = plain();
    let (mut sub, unsubscribed) = subscription(
        vec![
            Step::Message(raw("x.a", None, b"1")),
            Step::Message(raw("x.a", None, b"2")),
        ],
        &intake,
    );
    assert_eq!(sub.next().await.unwrap().payload.as_ref(), b"1");
    sub.unsubscribe().await.unwrap();
    assert!(
        sub.next().await.is_none(),
        "the buffered second message is not delivered after the unsubscribe"
    );
    sub.unsubscribe().await.unwrap();
    assert_eq!(
        *unsubscribed.lock().unwrap(),
        1,
        "a second unsubscribe does nothing"
    );
}

#[tokio::test]
async fn a_failed_unsubscribe_is_down_and_the_subscription_is_ended_all_the_same() {
    let intake = plain();
    let (mut sub, _) = subscription(
        vec![Step::FailUnsubscribe, Step::Message(raw("x.a", None, b"1"))],
        &intake,
    );
    // the scripted source learns it must fail only when it is polled: poll it once
    assert_eq!(sub.next().await.unwrap().payload.as_ref(), b"1");
    assert_eq!(
        sub.unsubscribe().await,
        Err(BusError::Down("failed to send unsubscribe".to_string()))
    );
    assert!(sub.next().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn a_next_that_is_dropped_loses_no_message() {
    let intake = plain();
    let (mut sub, _) = subscription(
        vec![
            Step::Pause(Duration::from_secs(5)),
            Step::Message(raw("x.a", None, b"late")),
        ],
        &intake,
    );
    // the call select!s against a shorter timer and is dropped, as the relay loops do on a cancellation token
    let first = tokio::time::timeout(Duration::from_secs(1), sub.next()).await;
    assert!(first.is_err(), "nothing within a second");
    let second = tokio::time::timeout(Duration::from_secs(10), sub.next()).await;
    assert_eq!(second.unwrap().unwrap().payload.as_ref(), b"late");
}

// ---- the wait of a request

fn source(steps: Vec<Step>) -> Script {
    Script::new(steps).0
}

#[tokio::test(start_paused = true)]
async fn the_servers_503_with_no_payload_is_no_responders_at_once_and_is_read_before_anything_is_opened()
 {
    let (intake, sealer) = keyed();
    let mut src = source(vec![Step::Message(status(503, "_INBOX.r", b""))]);
    let started = Instant::now();
    let outcome = await_reply(&mut src, &intake, started + Duration::from_secs(30)).await;
    assert_eq!(outcome, Err(BusError::NoResponders));
    assert_eq!(
        started.elapsed(),
        Duration::ZERO,
        "at once, not after the timeout"
    );
    assert!(
        sealer.calls().is_empty(),
        "the status has no envelope: nothing was opened"
    );
    assert_eq!(intake.counters(), BusCounters::default());
}

#[tokio::test(start_paused = true)]
async fn a_503_that_carries_a_payload_is_a_message_like_another() {
    let (intake, _) = keyed();
    let mut src = source(vec![
        Step::Message(status(503, "_INBOX.r", b"not a status")),
        Step::Silence,
    ]);
    let outcome = await_reply(&mut src, &intake, Instant::now() + Duration::from_secs(1)).await;
    // it does not open (no envelope), so it is dropped and the wait runs out
    assert_eq!(outcome, Err(BusError::Timeout));
    assert_eq!(intake.counters().dropped_unopened, 1);
}

#[tokio::test(start_paused = true)]
async fn a_reply_that_does_not_open_is_dropped_and_the_wait_goes_on_to_the_real_answer() {
    let (intake, sealer) = keyed();
    let inbox = Subject::new("_INBOX.r").unwrap();
    let mut good = TestSealer::prefix(&inbox, None);
    good.extend_from_slice(b"{\"success\":true}");
    let mut src = source(vec![
        Step::Message(raw("_INBOX.r", None, b"{\"forged\":true}")),
        Step::Message(raw("_INBOX.r", None, b"garbage bytes")),
        Step::Message(raw("_INBOX.r", None, &good)),
    ]);
    let outcome = await_reply(&mut src, &intake, Instant::now() + Duration::from_secs(30)).await;
    assert_eq!(outcome, Ok(Bytes::from_static(b"{\"success\":true}")));
    assert_eq!(intake.counters().dropped_unopened, 2);
    assert_eq!(sealer.calls(), ["open _INBOX.r"; 3]);
}

#[tokio::test(start_paused = true)]
async fn a_stranger_who_keeps_forging_replies_cannot_extend_the_deadline() {
    // one forged reply every 400 ms for ever; the deadline is one absolute instant, 1 s from the start
    let (intake, _) = keyed();
    let mut steps = Vec::new();
    for _ in 0..50 {
        steps.push(Step::Pause(Duration::from_millis(400)));
        steps.push(Step::Message(raw("_INBOX.r", None, b"forged")));
    }
    let mut src = source(steps);
    let started = Instant::now();
    let outcome = await_reply(&mut src, &intake, started + Duration::from_secs(1)).await;
    assert_eq!(outcome, Err(BusError::Timeout));
    assert_eq!(
        started.elapsed(),
        Duration::from_secs(1),
        "exactly the deadline: no forged reply gave it a new wait"
    );
    assert_eq!(
        intake.counters().dropped_unopened,
        2,
        "two arrived (400 ms, 800 ms) before it"
    );
}

#[tokio::test(start_paused = true)]
async fn the_reply_is_opened_whatever_the_subject_says_so_a_request_on_a_plain_subject_gets_its_sealed_answer()
 {
    let (intake, sealer) = keyed();
    let inbox = Subject::new("not-an-inbox-prefix.x").unwrap();
    let mut wire = TestSealer::prefix(&inbox, None);
    wire.extend_from_slice(b"answer");
    let mut src = source(vec![Step::Message(raw(inbox.as_str(), None, &wire))]);
    let outcome = await_reply(&mut src, &intake, Instant::now() + Duration::from_secs(1)).await;
    assert_eq!(outcome, Ok(Bytes::from_static(b"answer")));
    assert_eq!(sealer.calls(), ["open not-an-inbox-prefix.x"]);
}

#[tokio::test(start_paused = true)]
async fn a_reply_subscription_that_ends_after_the_publish_is_reply_lost() {
    let intake = plain();
    let mut src = source(vec![Step::End]);
    let outcome = await_reply(&mut src, &intake, Instant::now() + Duration::from_secs(30)).await;
    assert_eq!(outcome, Err(BusError::ReplyLost));
}

#[tokio::test(start_paused = true)]
async fn a_request_nobody_answers_is_a_timeout_after_exactly_its_timeout() {
    let intake = plain();
    let mut src = source(vec![Step::Silence]);
    let started = Instant::now();
    let outcome = await_reply(&mut src, &intake, started + Duration::from_secs(30)).await;
    assert_eq!(outcome, Err(BusError::Timeout));
    assert_eq!(started.elapsed(), Duration::from_secs(30));
}

#[test]
fn a_reply_step_is_what_admit_reply_says() {
    let (intake, _) = keyed();
    assert_eq!(
        intake.admit_reply(status(503, "_INBOX.r", b"")),
        ReplyStep::NoResponders
    );
    assert_eq!(
        intake.admit_reply(raw("_INBOX.r", None, b"x")),
        ReplyStep::Skip
    );
    assert_eq!(
        intake.admit_reply(raw("_INBOX.a b", None, b"x")),
        ReplyStep::Skip
    );
    assert_eq!(
        intake.counters(),
        BusCounters {
            skipped_malformed: 1,
            dropped_unopened: 1,
            slow_consumers: 0,
            dropped_down: 0
        }
    );
    let plain = plain();
    assert_eq!(
        plain.admit_reply(raw("_INBOX.r", None, b"x")),
        ReplyStep::Reply(Bytes::from_static(b"x"))
    );
}
