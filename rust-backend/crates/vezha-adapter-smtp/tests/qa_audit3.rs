//! AUDIT-3 QA (VEZHA-208), finding F1: the deterministic half of "a send that is dropped leaves no partial message and no open connection".
//! The replacement `qa_audit2::sends_aborted_at_random_points_leave_only_whole_messages_and_a_usable_mailer` judges the stored messages
//! whole, but on the QA host not one of the 60 aborted sends was stored in any of 40 runs (the clause had nothing to judge), so a mailer that
//! cut the data section survived it. Here the relay READS the whole data section and never answers (`Act::Stall`), the caller drops the
//! send: the data section the relay read is judged, every time.

mod support;

use std::time::Duration;

use support::server::Ev;
use support::{Act, LIMITS, Script, Server, mail, mailer, mime, plain_settings};
use vezha_application::Mailer;

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_send_dropped_after_the_data_reached_the_relay_leaves_one_whole_message_and_no_open_connection()
 {
    for size in [10usize, 70_000, 200_000, 1_000_000] {
        let server = Server::start(Script {
            body: Act::Stall,
            ..Script::open()
        })
        .await;
        let m = mailer(plain_settings(&server));
        let body = "x".repeat(size);
        let outer = tokio::time::timeout(
            Duration::from_millis(1500),
            m.send(&mail("a@example.test", "dropped", &body), LIMITS),
        )
        .await;
        assert!(
            outer.is_err(),
            "{size}: the relay never answers, the drop is ours"
        );
        let settled = server
            .wait_for(Duration::from_secs(10), |conns| {
                conns.iter().all(|c| c.closed || c.quit)
            })
            .await;
        assert!(settled, "{size}: the connection of the dropped send ended");
        let conns = server.connections();
        assert_eq!(conns.len(), 1, "{size}: one connection");
        let data: Vec<&Vec<u8>> = conns[0]
            .events
            .iter()
            .filter_map(|e| match e {
                Ev::Data { stuffed, .. } => Some(stuffed),
                _ => None,
            })
            .collect();
        assert_eq!(data.len(), 1, "{size}: one data section reached the relay");
        let parsed = mime::parse(data[0]);
        assert_eq!(parsed.subject(), "dropped");
        assert_eq!(
            parsed.body_text(),
            format!("{body}\r\n"),
            "{size}: the data section the relay read is the whole message"
        );
    }
}
