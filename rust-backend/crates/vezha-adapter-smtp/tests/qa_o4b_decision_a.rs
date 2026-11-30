//! VEZHA-36 O4b QA: decision (a), "an accepted message is a delivery", attacked from the relay's side with a relay of this file's own (a tokio
//! TCP script, not the recording server of `tests/support`, which cannot split or delay a reply).
//!
//! What a caller may believe after `send`:
//!
//! * `Ok(())`: the relay said `2xx` to the end of the data. Nothing after it (the `QUIT`) can turn that into a failure.
//! * `Err(..)`: the relay did NOT say `2xx` to the end of the data (refused it, said something that is not a reply, said nothing before the bound, hung up).
//!   The relay may nevertheless have queued the message (at-least-once: a caller that retries can deliver twice); that is the old behaviour and is pinned
//!   here as such ("believes failure, relay has the message": `Silent`, `OkGarbled`, `Ok354`, `CloseBeforeReply`, `OkAfter` past the bound).
//! * No duplicate is ever made INSIDE the adapter: one `send` is one connection, for every relay behaviour and for a drop at any instant.

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use vezha_adapter_smtp::{SmtpMailer, SmtpSettings};
use vezha_application::{Mail, MailError, MailFailureClass, MailLimits, MailStage, Mailer};

#[derive(Clone, Copy, Debug)]
enum End {
    /// `250` after this many milliseconds (counted from the end of the data).
    OkAfter(u64),
    /// `25`, a pause, `0 queued` (one reply split across TCP segments).
    OkSplit,
    /// `250` and then the connection is closed at once (the `QUIT` is never read).
    OkThenClose,
    /// `250-queued` / `250 ok` (a multi-line reply).
    OkMultiline,
    /// `25O queued` (not a reply).
    OkGarbled,
    /// `354 more` (a positive reply of the wrong class).
    Ok354,
    /// `200 ok` (a positive completion that is not `250`).
    Ok200,
    /// `250` and the reply to the `QUIT` in ONE write.
    Pipelined,
    /// `250` and a stray `250` in ONE write.
    Stray,
    Refuse554,
    Refuse451,
    /// The data is read, nothing is ever said (the connection stays open).
    Silent,
    /// The data is read and the connection is closed before any reply.
    CloseBeforeReply,
    /// `354`, and then the relay stops reading for good.
    StallAfter354,
}

#[derive(Clone, Copy, Debug)]
enum Quit {
    Answer,
    Stall,
    Close,
    Error421,
}

#[derive(Default)]
struct Seen {
    connections: AtomicUsize,
    messages: AtomicUsize,
    /// The relay read the client's EOF (the client closed) at this many ms after the start of the run.
    eof_ms: Mutex<Vec<u128>>,
    quits: AtomicUsize,
}

async fn serve(listener: TcpListener, end: End, quit: Quit, seen: Arc<Seen>, t0: Instant) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        seen.connections.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(connection(stream, end, quit, seen.clone(), t0));
    }
}

async fn connection(stream: TcpStream, end: End, quit: Quit, seen: Arc<Seen>, t0: Instant) {
    let (r, mut w) = stream.into_split();
    let mut r = BufReader::new(r);
    let mut line = String::new();
    macro_rules! say {
        ($text:expr) => {
            let _ = w.write_all($text).await;
            let _ = w.flush().await;
        };
    }
    say!(b"220 qa\r\n");
    loop {
        line.clear();
        match r.read_line(&mut line).await {
            Ok(0) | Err(_) => {
                seen.eof_ms.lock().unwrap().push(t0.elapsed().as_millis());
                return;
            }
            Ok(_) => {}
        }
        let up = line.trim_end().to_ascii_uppercase();
        if up.starts_with("EHLO") {
            say!(b"250-qa\r\n250-8BITMIME\r\n250-SMTPUTF8\r\n250 AUTH PLAIN LOGIN\r\n");
        } else if up.starts_with("AUTH") {
            say!(b"235 ok\r\n");
        } else if up.starts_with("MAIL") || up.starts_with("RCPT") {
            say!(b"250 ok\r\n");
        } else if up == "DATA" {
            say!(b"354 go\r\n");
            if matches!(end, End::StallAfter354) {
                tokio::time::sleep(Duration::from_secs(30)).await;
                return;
            }
            loop {
                line.clear();
                match r.read_line(&mut line).await {
                    Ok(0) | Err(_) => {
                        seen.eof_ms.lock().unwrap().push(t0.elapsed().as_millis());
                        return;
                    }
                    Ok(_) => {}
                }
                if line == ".\r\n" {
                    break;
                }
            }
            seen.messages.fetch_add(1, Ordering::SeqCst);
            match end {
                End::OkAfter(ms) => {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    say!(b"250 queued\r\n");
                }
                End::OkSplit => {
                    say!(b"25");
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    say!(b"0 queued\r\n");
                }
                End::OkThenClose => {
                    say!(b"250 queued\r\n");
                    return;
                }
                End::OkMultiline => {
                    say!(b"250-queued\r\n250 ok\r\n");
                }
                End::OkGarbled => {
                    say!(b"25O queued\r\n");
                }
                End::Ok354 => {
                    say!(b"354 more\r\n");
                }
                End::Ok200 => {
                    say!(b"200 ok\r\n");
                }
                End::Pipelined => {
                    say!(b"250 queued\r\n221 bye\r\n");
                }
                End::Stray => {
                    say!(b"250 queued\r\n250 stray\r\n");
                }
                End::Refuse554 => {
                    say!(b"554 5.3.0 refused\r\n");
                }
                End::Refuse451 => {
                    say!(b"451 4.3.0 later\r\n");
                }
                End::Silent => {}
                End::CloseBeforeReply => return,
                End::StallAfter354 => unreachable!(),
            }
        } else if up == "QUIT" {
            seen.quits.fetch_add(1, Ordering::SeqCst);
            match quit {
                Quit::Answer => {
                    say!(b"221 bye\r\n");
                    return;
                }
                Quit::Stall => {
                    // never answer; wait for the client to go
                    loop {
                        line.clear();
                        match r.read_line(&mut line).await {
                            Ok(0) | Err(_) => {
                                seen.eof_ms.lock().unwrap().push(t0.elapsed().as_millis());
                                return;
                            }
                            Ok(_) => {}
                        }
                    }
                }
                Quit::Close => return,
                Quit::Error421 => {
                    say!(b"421 4.4.2 closing\r\n");
                    return;
                }
            }
        } else {
            say!(b"500 what\r\n");
        }
    }
}

struct Run {
    result: Result<(), MailError>,
    took: Duration,
    seen: Arc<Seen>,
}

async fn start(end: End, quit: Quit) -> (SmtpMailer, Arc<Seen>, Instant) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Seen::default());
    let t0 = Instant::now();
    tokio::spawn(serve(listener, end, quit, seen.clone(), t0));
    let mailer = SmtpMailer::new(
        SmtpSettings::new("127.0.0.1", port, "u", "p", "Vezha <alerts@vezha.test>")
            .plaintext_loopback_for_tests(),
    );
    (mailer, seen, t0)
}

fn mail() -> Mail {
    Mail {
        to: "ops@vezha.test".to_string(),
        subject: "s".to_string(),
        body: "b".to_string(),
    }
}

async fn run(end: End, quit: Quit, total_ms: u64) -> Run {
    let (mailer, seen, _) = start(end, quit).await;
    let limits = MailLimits {
        connect_timeout: Duration::from_secs(2),
        total_timeout: Duration::from_millis(total_ms),
    };
    let started = Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(20), mailer.send(&mail(), limits))
        .await
        .expect("the send outlived every bound");
    let took = started.elapsed();
    // let the relay's tasks settle (a close is read, a late reply is written)
    tokio::time::sleep(Duration::from_millis(100)).await;
    Run { result, took, seen }
}

fn failure(result: &Result<(), MailError>) -> Option<(MailStage, MailFailureClass)> {
    match result {
        Err(MailError::Failed { stage, class, .. }) => Some((*stage, *class)),
        _ => None,
    }
}

/// The matrix: what the caller believes for every relay behaviour at the end of the data, and what the relay has. ONE connection every time.
#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn the_caller_believes_a_delivery_exactly_when_the_relay_said_2xx_to_the_end_of_the_data() {
    use MailFailureClass as C;
    use MailStage as S;
    // (end, believes delivery, the failure when not, the relay has the message)
    let rows: Vec<(End, bool, Option<(S, C)>)> = vec![
        (End::OkAfter(0), true, None),
        (End::OkSplit, true, None),
        (End::OkThenClose, true, None),
        (End::OkMultiline, true, None),
        (End::Ok200, true, None),
        (End::Pipelined, true, None),
        (End::Stray, true, None),
        (End::OkGarbled, false, Some((S::Send, C::Network))),
        (End::Ok354, false, Some((S::Send, C::Network))),
        (End::Refuse554, false, Some((S::Send, C::SmtpPermanent))),
        (End::Refuse451, false, Some((S::Send, C::SmtpTransient))),
        (End::CloseBeforeReply, false, Some((S::Send, C::Network))),
        (End::Silent, false, Some((S::TimedOut, C::Timeout))),
        (End::StallAfter354, false, Some((S::TimedOut, C::Timeout))),
    ];
    for (end, delivered, why) in rows {
        let run = run(end, Quit::Answer, 1200).await;
        assert_eq!(
            run.result.is_ok(),
            delivered,
            "{end:?}: the caller's belief ({:?})",
            run.result
        );
        assert_eq!(failure(&run.result), why, "{end:?}");
        assert_eq!(
            run.seen.connections.load(Ordering::SeqCst),
            1,
            "{end:?}: one send is one connection, never a second try inside the adapter"
        );
        // a failure that came AFTER the relay had the whole message is the at-least-once case (R1): pinned, not hidden
        let has = run.seen.messages.load(Ordering::SeqCst);
        match end {
            End::StallAfter354 => assert_eq!(has, 0, "{end:?}"),
            End::Refuse554 | End::Refuse451 => assert_eq!(has, 1, "{end:?}: the data was read"),
            _ => assert_eq!(has, 1, "{end:?}"),
        }
    }
}

/// What comes after the `250`: the `QUIT`. A courtesy: the send is `Ok` whatever the relay does with it, and the wait for it is bounded by the grace
/// (2 s), not by the total bound, unless the total bound is shorter.
#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn nothing_after_the_250_turns_a_delivery_into_a_failure() {
    for quit in [Quit::Answer, Quit::Stall, Quit::Close, Quit::Error421] {
        let run = run(End::OkAfter(0), quit, 6000).await;
        assert_eq!(run.result, Ok(()), "{quit:?}");
        assert_eq!(run.seen.connections.load(Ordering::SeqCst), 1);
        assert_eq!(run.seen.messages.load(Ordering::SeqCst), 1);
        if matches!(quit, Quit::Stall) {
            assert!(
                run.took >= Duration::from_millis(1900) && run.took < Duration::from_millis(3500),
                "the QUIT has a grace of 2 s of its own: {:?}",
                run.took
            );
        } else {
            assert!(
                run.took < Duration::from_millis(1900),
                "{quit:?}: {:?}",
                run.took
            );
        }
        // the client closed the connection (the relay read an EOF): nothing is leaked
        assert!(
            !run.seen.eof_ms.lock().unwrap().is_empty()
                || matches!(quit, Quit::Close | Quit::Error421 | Quit::Answer),
            "{quit:?}: the client left the connection open"
        );
    }
}

/// The total bound that ends the send while the `QUIT` is on its way: the `250` arrives 200 ms before the bound, the `QUIT` is never answered, the bound
/// (not the grace) ends the wait, and the answer is still `Ok`.
#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn the_total_bound_inside_the_quit_is_still_a_delivery() {
    let run = run(End::OkAfter(1000), Quit::Stall, 1200).await;
    assert_eq!(run.result, Ok(()));
    assert!(
        run.took >= Duration::from_millis(1150) && run.took < Duration::from_millis(2500),
        "the bound ended it: {:?}",
        run.took
    );
    assert_eq!(run.seen.connections.load(Ordering::SeqCst), 1);
}

/// The race of "the `250`" against "the bound": the relay answers 400 ms after the data and the bound moves from 200 ms to 1200 ms in steps of 50 ms (one flip, wherever the load puts it).
/// Every run is `Ok` or `TimedOut` (nothing else, no hang, never two connections); `Ok` is monotone in the bound (no tie turns an `Ok` into a
/// failure when the bound grows); the point where it flips is printed. A `TimedOut` with the message at the relay is the old, accepted R1.
#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn the_250_racing_the_bound_is_ok_or_timed_out_and_monotone() {
    let mut outcomes = Vec::new();
    for total in (200..=1200).step_by(50) {
        let run = run(End::OkAfter(400), Quit::Answer, total).await;
        let ok = match &run.result {
            Ok(()) => true,
            Err(MailError::Failed {
                stage: MailStage::TimedOut,
                class: MailFailureClass::Timeout,
                ..
            }) => false,
            other => panic!("total {total}: {other:?}"),
        };
        assert_eq!(
            run.seen.connections.load(Ordering::SeqCst),
            1,
            "total {total}"
        );
        outcomes.push((total, ok));
    }
    eprintln!("race: {outcomes:?}");
    let first_ok = outcomes.iter().position(|(_, ok)| *ok);
    if let Some(at) = first_ok {
        assert!(
            outcomes[at..].iter().all(|(_, ok)| *ok),
            "Ok must be monotone in the bound: {outcomes:?}"
        );
    }
    assert!(
        !outcomes.first().unwrap().1,
        "a bound far before the 250 is a timeout"
    );
    assert!(
        outcomes.last().unwrap().1,
        "a bound far after the 250 is a delivery"
    );
}

/// Cancel (the future dropped, as the HTTP server drops the handler of a client that went away) at every stage: before the data, with the data
/// sent and the `250` not yet there, right after the `250` (inside the `QUIT`), inside the grace. One connection, never a second; the client
/// closes the connection promptly after the drop (nothing outlives the future). What the caller believes is: nothing (it got no answer).
#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_drop_at_any_instant_makes_no_second_connection_and_leaks_none() {
    for drop_after in [1u64, 20, 150, 380, 430, 700, 1500, 2600] {
        let (mailer, seen, t0) = start(End::OkAfter(400), Quit::Stall).await;
        let limits = MailLimits {
            connect_timeout: Duration::from_secs(2),
            total_timeout: Duration::from_secs(30),
        };
        let m = mail();
        let outcome =
            tokio::time::timeout(Duration::from_millis(drop_after), mailer.send(&m, limits)).await;
        let dropped_at = t0.elapsed().as_millis();
        // wait for the relay to see the client go
        let deadline = Instant::now() + Duration::from_secs(3);
        while seen.eof_ms.lock().unwrap().is_empty() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            seen.connections.load(Ordering::SeqCst),
            1,
            "drop at {drop_after}"
        );
        if outcome.is_err() {
            let eof = seen.eof_ms.lock().unwrap().first().copied();
            let eof = eof.unwrap_or_else(|| {
                panic!("drop at {drop_after}: the client never closed the connection")
            });
            assert!(
                eof <= dropped_at + 900,
                "drop at {drop_after}: closed at {eof} ms, dropped at {dropped_at} ms (the relay was sleeping until 400 ms after the data)"
            );
        } else {
            // the send ended before the drop (the grace is 2 s): it was a delivery
            assert_eq!(outcome.unwrap(), Ok(()), "drop at {drop_after}");
        }
    }
}
