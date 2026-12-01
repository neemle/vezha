//! VEZHA-36 O0 QA-fix batch (F7): the contract scenarios that were cheap to write on the doubles and that the suites of
//! `contract.rs` and `contract_qa.rs` leave out, each one RED against a broken double (`qa_mutants_tests.rs`):
//!
//! * [`port_contract_token_lifetime`]: the verifier has a valid-token case, accepts a token until its expiry and refuses it
//!   after (the provider's `exp` check; needs a clock the harness can move);
//! * [`port_contract_event_bus_timeout`]: a request times out when its `timeout` passes, not before;
//! * [`port_contract_mailer_delivery`]: a mail that was sent is delivered once, as sent, in order; a mail that failed is not;
//! * [`port_contract_mailer_disabled`] (VEZHA-36 O4): the mailer of a deployment with no relay is not configured and says
//!   `NotConfigured` to every send;
//! * [`port_contract_mailer_hostile_input`] (VEZHA-36 O4): an address that could carry a second recipient or a header is refused and
//!   delivers nothing, a subject with line breaks is delivered as that subject to the one recipient;
//! * [`port_contract_agent_gateway_tunnel`]: frames go both ways in order and intact, tunnels are independent, and a tunnel
//!   ends for the REASON it ended ([`TunnelEnd`]: closed, stalled, stream ended, session ended by the agent).
//!
//! Like the other suites they are `async fn`s that panic with the line of the contract, use no timer of their own (a caller
//! passes `wait` where time must pass: the double moves its `ManualClock`, a real adapter sleeps) and run unchanged on a
//! double and on a real server behind a thin adapter.

use std::cell::Cell;
use std::time::Duration;

use bytes::Bytes;
use uuid::Uuid;

use super::contract_qa::Wait;
use super::exec::{join2, yield_now};
use super::gateway::AgentEnd;
use crate::event_bus::{BusError, EventBus};
use crate::gateway::{
    AgentGateway, FrameKind, GatewayErrorKind, SessionId, TUNNEL_FRAME_MAX_BYTES, TunnelEnd,
    TunnelFrame, TunnelKind,
};
use crate::identity::{
    AdminVerdict, IdentityAdmin, IdentityErrorKind, IdentityStep, NewIdentityUser, TokenGrant,
    TokenVerifier,
};
use crate::mailer::{Mail, MailLimits, Mailer};
use crate::subjects::{Subject, SubjectPattern};

/// The token lifetime of the provider: a valid access token is accepted by `userinfo` and `verify_admin_role` (an admin's is
/// `Admin`), it is still accepted up to the last second of its `expires_in`, and after that it is `Rejected` at `Userinfo`
/// and `NotAdmin` (a failed expiry is a decision, not `Unknown`). `email` is an address the provider does not know yet; the
/// provider must allow the password grant. `wait` lets time pass.
pub async fn port_contract_token_lifetime(
    admin: &dyn IdentityAdmin,
    verifier: &dyn TokenVerifier,
    email: &str,
    wait: Wait<'_>,
) {
    let token = admin.admin_token().await.expect("identity: an admin token");
    let user = NewIdentityUser {
        email: email.to_string(),
        password: "contract-Password-1".to_string(),
        name: "Contract Lifetime".to_string(),
    };
    let id = admin
        .create_user(&token, &user)
        .await
        .expect("identity: create a user");
    admin
        .set_platform_admin_role(&token, &id, true)
        .await
        .expect("identity: grant the role");
    let tokens = admin
        .exchange_token(&TokenGrant::Password {
            username: email.to_string(),
            password: "contract-Password-1".to_string(),
            scope: "openid".to_string(),
        })
        .await
        .expect("identity: the password grant");
    assert!(
        tokens.expires_in > 1,
        "identity: an access token has a lifetime of more than one second"
    );
    let lifetime = u64::try_from(tokens.expires_in).expect("a positive lifetime");

    let profile = verifier
        .userinfo(&tokens.access_token)
        .await
        .expect("verifier: userinfo of a valid token");
    assert_eq!(
        profile.email.to_lowercase(),
        email.to_lowercase(),
        "verifier: userinfo of a valid token says whose it is"
    );
    assert_eq!(
        verifier.verify_admin_role(&tokens.access_token).await,
        AdminVerdict::Admin,
        "verifier: a valid token of an admin is Admin"
    );

    wait(Duration::from_secs(lifetime - 1)).await;
    verifier
        .userinfo(&tokens.access_token)
        .await
        .expect("verifier: a token is accepted until its expiry");
    assert_eq!(
        verifier.verify_admin_role(&tokens.access_token).await,
        AdminVerdict::Admin,
        "verifier: an admin token is Admin until its expiry"
    );

    wait(Duration::from_secs(2)).await;
    let err = verifier
        .userinfo(&tokens.access_token)
        .await
        .expect_err("verifier: userinfo after the token's expiry");
    assert_eq!(
        (err.step, err.kind),
        (IdentityStep::Userinfo, IdentityErrorKind::Rejected),
        "verifier: a token past its expiry is Rejected at Userinfo"
    );
    assert_eq!(
        verifier.verify_admin_role(&tokens.access_token).await,
        AdminVerdict::NotAdmin,
        "verifier: a token past its expiry is NotAdmin (accepted after its expiry)"
    );
    admin
        .delete_user(&token, &id)
        .await
        .expect("identity: delete");
}

/// The timer of a request: with a silent responder, `request(.., 2 s)` is still waiting after 1 s and is `Timeout` after 3 s
/// (never `NoResponders`, never an answer). `prefix` as in `port_contract_event_bus`; `wait` lets time pass (the double moves
/// its clock and times the due requests out, a real adapter sleeps). A reply published after the timeout is dropped, not an
/// error.
pub async fn port_contract_event_bus_timeout(bus: &dyn EventBus, prefix: &str, wait: Wait<'_>) {
    let silent = Subject::new(format!("{prefix}.silent")).expect("the contract's subject is valid");
    let mut responder = bus
        .subscribe(&SubjectPattern::exact(&silent))
        .await
        .expect("bus: subscribe");
    let done = Cell::new(false);
    let ask = async {
        let reply = bus
            .request(&silent, Bytes::from_static(b"ping"), Duration::from_secs(2))
            .await;
        done.set(true);
        reply
    };
    let time = async {
        wait(Duration::from_secs(1)).await;
        yield_now().await;
        assert!(
            !done.get(),
            "bus: a request does not time out before its timeout"
        );
        wait(Duration::from_secs(2)).await;
        yield_now().await;
        assert!(
            done.get(),
            "bus: a request times out when its timeout passes"
        );
    };
    let (reply, ()) = join2(ask, time).await;
    assert_eq!(
        reply,
        Err(BusError::Timeout),
        "bus: a request nobody answers is Timeout"
    );

    let seen = responder
        .next()
        .await
        .expect("bus: the silent responder saw the request");
    let inbox = seen.reply.expect("bus: a request carries a reply subject");
    bus.publish(&inbox, Bytes::from_static(b"late"))
        .await
        .expect("bus: a reply after the timeout is dropped, not an error");
    responder.unsubscribe().await.expect("bus: unsubscribe");
}

/// Delivery: what was sent arrives once, as sent, in order; a mail that failed arrives nowhere. `delivered` reads what the
/// relay has received so far (the double's outbox, the stub server's inbox); `to` is a mailbox the relay accepts.
pub async fn port_contract_mailer_delivery(
    mailer: &dyn Mailer,
    to: &str,
    delivered: &dyn Fn() -> Vec<Mail>,
) {
    let limits = MailLimits {
        connect_timeout: Duration::from_secs(5),
        total_timeout: Duration::from_secs(10),
    };
    let before = delivered().len();
    let first = Mail {
        to: to.to_string(),
        subject: "contract one".to_string(),
        body: "first body".to_string(),
    };
    let second = Mail {
        to: to.to_string(),
        subject: "contract two".to_string(),
        body: "second body".to_string(),
    };
    mailer
        .send(&first, limits)
        .await
        .expect("mailer: a valid mail is sent");
    mailer
        .send(&second, limits)
        .await
        .expect("mailer: a second valid mail is sent");
    let got = delivered();
    assert_eq!(
        got.len(),
        before + 2,
        "mailer: every mail that was sent is delivered, once"
    );
    assert_eq!(
        got[before..],
        [first, second.clone()],
        "mailer: the mails are delivered as sent, in order"
    );

    let bad = Mail {
        to: "not an address".to_string(),
        ..second
    };
    mailer
        .send(&bad, limits)
        .await
        .expect_err("mailer: an address that does not parse");
    assert_eq!(
        delivered().len(),
        before + 2,
        "mailer: a mail that failed is not delivered"
    );
}

/// The mailer of a deployment with no relay (VEZHA-36 O4): it says it is not configured, and every send, whatever the mail (a good
/// address, one that does not parse, an empty subject), is `NotConfigured`: no address is looked at and nothing is delivered (the
/// callers skip mail on this error, and ask `is_configured` where they must answer before any side effect).
pub async fn port_contract_mailer_disabled(mailer: &dyn Mailer, to: &str) {
    let limits = MailLimits {
        connect_timeout: Duration::from_secs(5),
        total_timeout: Duration::from_secs(10),
    };
    assert!(
        !mailer.is_configured(),
        "mailer: a mailer with no relay says it is not configured"
    );
    for (address, subject) in [(to, "contract"), ("not an address", "contract"), (to, "")] {
        let mail = Mail {
            to: address.to_string(),
            subject: subject.to_string(),
            body: "contract body".to_string(),
        };
        assert_eq!(
            mailer.send(&mail, limits).await,
            Err(crate::mailer::MailError::NotConfigured),
            "mailer: every send with no relay is NotConfigured ({address:?})"
        );
    }
}

/// Hostile input (VEZHA-36 O4): an address that could carry a second recipient or a header (a line break, a NUL, a list) is refused as
/// `InvalidTo` / `InvalidRequest` and delivers nothing; a subject that carries line breaks and the text of a header is delivered as THAT
/// subject, once, to the one recipient, never as a header of its own (the relay's inbox shows one mail to `to` whose subject is the text
/// sent). `delivered` reads what the relay received (its `to` is what the relay recorded for the recipient); `to` is a mailbox it accepts.
pub async fn port_contract_mailer_hostile_input(
    mailer: &dyn Mailer,
    to: &str,
    delivered: &dyn Fn() -> Vec<Mail>,
) {
    let limits = MailLimits {
        connect_timeout: Duration::from_secs(5),
        total_timeout: Duration::from_secs(10),
    };
    let before = delivered().len();
    for hostile in [
        format!("{to}\r\nBcc: evil@example.test"),
        format!("{to}\nBcc: evil@example.test"),
        format!("{to}, evil@example.test"),
        format!("{to}; evil@example.test"),
        format!("{to}\0"),
        format!("evil\r\n{to}"),
    ] {
        let mail = Mail {
            to: hostile.clone(),
            subject: "hostile".to_string(),
            body: "body".to_string(),
        };
        match mailer
            .send(&mail, limits)
            .await
            .expect_err("mailer: an address that could carry a second recipient or a header")
        {
            crate::mailer::MailError::Failed { stage, class, .. } => {
                assert_eq!(
                    (stage, class),
                    (
                        crate::mailer::MailStage::InvalidTo,
                        crate::mailer::MailFailureClass::InvalidRequest
                    ),
                    "mailer: {hostile:?} is an invalid recipient, not retried"
                );
            }
            other => panic!("mailer: {hostile:?} is a Failed, got {other:?}"),
        }
    }
    assert_eq!(
        delivered().len(),
        before,
        "mailer: a recipient that is refused delivers nothing"
    );

    let subject = "Alert\r\nBcc: evil@example.test\r\n\r\nInjected: body";
    let mail = Mail {
        to: to.to_string(),
        subject: subject.to_string(),
        body: "plain body".to_string(),
    };
    mailer
        .send(&mail, limits)
        .await
        .expect("mailer: a subject with line breaks is just a subject");
    let got = delivered();
    assert_eq!(
        got.len(),
        before + 1,
        "mailer: one mail, not two, for a subject with line breaks"
    );
    assert_eq!(
        got[before].to, to,
        "mailer: the one recipient is the one asked for"
    );
    assert_eq!(
        got[before].subject, subject,
        "mailer: the subject is delivered as the subject, not as a header"
    );
    assert_eq!(
        got[before].body, "plain body",
        "mailer: and the body is the body"
    );
}

fn frame(kind: &str, payload: &'static [u8]) -> TunnelFrame {
    TunnelFrame {
        kind: FrameKind::parse(kind).expect("the contract names a frame kind of the closed set"),
        payload: Bytes::from_static(payload),
    }
}

/// The tunnel of a gateway: frames go both ways in order and intact (kind and payload), two tunnels do not see each other's
/// frames, the frames queued before the end are delivered before it, and the tunnel ends for the reason it ended
/// ([`TunnelEnd`]), the same reason on every later `recv`: `Closed` when the browser side closes, and what `agent` ends it with
/// for the other three. `online` is a server the harness has connected; `prefix` makes the session ids unique.
pub async fn port_contract_agent_gateway_tunnel(
    gateway: &dyn AgentGateway,
    agent: &dyn AgentEnd,
    online: Uuid,
    prefix: &str,
) {
    let session = |name: &str| SessionId(format!("{prefix}-{name}"));
    let open =
        |name: &str| gateway.open_tunnel(online, session(name), TunnelKind::Terminal, Bytes::new());

    // frames, both ways, in order, per tunnel
    let mut a = open("a")
        .await
        .expect("gateway: a tunnel to a connected agent");
    let mut b = open("b")
        .await
        .expect("gateway: a second tunnel to the same agent");
    a.tx.send(frame("terminal-data", b"one"))
        .await
        .expect("gateway: send a frame");
    a.tx.send(frame("terminal-resize", b"two"))
        .await
        .expect("gateway: send a frame");
    b.tx.send(frame("terminal-data", b"other"))
        .await
        .expect("gateway: send a frame");
    assert_eq!(
        agent.frames_received(&session("a")).await,
        vec![
            frame("terminal-data", b"one"),
            frame("terminal-resize", b"two")
        ],
        "gateway: the frames of the browser reach the agent, in order, kind and payload intact"
    );
    assert_eq!(
        agent.frames_received(&session("b")).await,
        vec![frame("terminal-data", b"other")],
        "gateway: a tunnel does not see the frames of another"
    );
    agent
        .send_to_browser(&session("a"), frame("terminal-data", b"out-1"))
        .await;
    agent
        .send_to_browser(&session("a"), frame("terminal-data", b"out-2"))
        .await;
    agent
        .send_to_browser(&session("b"), frame("terminal-data", b"out-b"))
        .await;
    assert_eq!(
        a.rx.recv().await,
        Ok(frame("terminal-data", b"out-1")),
        "gateway: the frames of the agent reach the browser, in order"
    );
    assert_eq!(a.rx.recv().await, Ok(frame("terminal-data", b"out-2")));
    assert_eq!(
        b.rx.recv().await,
        Ok(frame("terminal-data", b"out-b")),
        "gateway: a tunnel does not receive the frames of another"
    );

    // the size of a frame, ONE rule on every shape (VEZHA-36 O5b, Q7): the largest frame is taken, one byte more is refused, and the
    // refusal is of that frame: the tunnel stays open for the next one
    b.tx.send(TunnelFrame {
        kind: FrameKind::TerminalData,
        payload: Bytes::from(vec![7u8; TUNNEL_FRAME_MAX_BYTES]),
    })
    .await
    .expect("gateway: a frame of the largest size is taken");
    let refused = b
        .tx
        .send(TunnelFrame {
            kind: FrameKind::TerminalData,
            payload: Bytes::from(vec![7u8; TUNNEL_FRAME_MAX_BYTES + 1]),
        })
        .await
        .expect_err("gateway: a frame one byte over the limit is refused");
    assert_eq!(
        refused.kind,
        GatewayErrorKind::Other,
        "gateway: a frame over the limit is refused as Other (text `Tunnel frame too large`), not as a failure of the way to the agent"
    );
    b.tx.send(frame("terminal-data", b"after"))
        .await
        .expect("gateway: the refusal is of the frame, the tunnel stays open");
    let seen = agent.frames_received(&session("b")).await;
    assert_eq!(
        seen.len(),
        3,
        "gateway: the largest frame and the one after it reached the agent, the refused one did not"
    );
    assert_eq!(seen[1].payload.len(), TUNNEL_FRAME_MAX_BYTES);

    // closed from the browser side: a plain end, sticky, and no send after it
    a.tx.close().await.expect("gateway: close the tunnel");
    assert_eq!(
        a.rx.recv().await,
        Err(TunnelEnd::Closed),
        "gateway: a tunnel the browser side closed ends as Closed"
    );
    assert_eq!(a.rx.recv().await, Err(TunnelEnd::Closed));
    assert!(
        a.tx.send(frame("terminal-data", b"late")).await.is_err(),
        "gateway: no send after the end"
    );
    assert!(
        b.tx.send(frame("terminal-data", b"still")).await.is_ok(),
        "gateway: closing one tunnel leaves the other open"
    );
    b.tx.close().await.expect("gateway: close the tunnel");

    // ended from the agent's side: what was queued first, then the reason, and the reason stays
    for reason in agent.supported_ends() {
        let name = format!("{reason:?}");
        let name = name.as_str();
        let mut tunnel = open(name).await.expect("gateway: open a tunnel");
        agent
            .send_to_browser(&session(name), frame("terminal-data", b"last"))
            .await;
        agent.end(&session(name), reason).await;
        assert_eq!(
            tunnel.rx.recv().await,
            Ok(frame("terminal-data", b"last")),
            "gateway: what was queued before the end is delivered before it ({reason:?})"
        );
        assert_eq!(
            tunnel.rx.recv().await,
            Err(reason),
            "gateway: a tunnel ends for the reason it ended ({reason:?})"
        );
        assert_eq!(
            tunnel.rx.recv().await,
            Err(reason),
            "gateway: the end reason does not change on a later recv ({reason:?})"
        );
        assert!(
            tunnel
                .tx
                .send(frame("terminal-data", b"late"))
                .await
                .is_err(),
            "gateway: no send after the end ({reason:?})"
        );
    }
}
