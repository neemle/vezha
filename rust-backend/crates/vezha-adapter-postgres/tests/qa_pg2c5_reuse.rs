//! VEZHA-35 PG2c-5 QA (plain tier, a fake endpoint, no database): a pool that REUSES a stalled connection IS visible to the plain tier.
//!
//! The dev's record (`rust-backend/TESTING.md`, `## VEZHA-35 PG2c-5`, section 4) says the plain tier cannot see the plants `no_condemn`,
//! `fast` and `reuse`, because the driver's connect runs two setup statements (`SET TIME ZONE`, `SET CLIENT_ENCODING`) and the fake of
//! `common/fault.rs` swallows them, so no connection is ever handed out. That is a limit of THAT fake, not of the plain tier: this one
//! speaks the extended protocol just far enough to answer the setup (and every later statement) like a quiet server, and goes silent on
//! command. A connect completes, a connection is handed out, and the pool's rules about a connection that stalled can be asserted on
//! counts of accepted connections and of the pool's own places, with no clock threshold:
//!
//! * a call DROPPED while its statement is unanswered (the session tick's bound) leaves no connection in the pool, and the next call
//!   needs a NEW connection (kills `no_condemn` and `reuse`: the connection would be returned, size 1);
//! * a connection that went silent while it was IDLE in the pool is not handed out again: the `Verified` recycle asks it and replaces
//!   it, so the next call is answered on a new connection (kills `fast` and `reuse`: the statement would be sent into the silence).
//!
//! The only waits are for EVENTS (a statement reached the fake; a call ended) with a bound that is a failure message, never an assertion
//! on how long something took.
mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;
use vezha_adapter_postgres::{PgClusterAccess, PgPool};
use vezha_application::ClusterAccess;

/// What the endpoint counts and how it behaves (shared with the tasks of its connections).
struct Shared {
    accepted: AtomicUsize,
    /// Statements that are not the driver's own `SET` setup and reached the endpoint while it listened (a ping of the pool counts).
    statements: AtomicUsize,
    /// A connection goes silent for good at the first statement that is not a `SET`.
    stall_on_statement: AtomicBool,
    /// Connections whose number (0 based, in order of arrival) is below this are silent: they read and drop everything.
    silent_below: AtomicUsize,
}

struct Fake {
    url: String,
    shared: Arc<Shared>,
    acceptor: tokio::task::JoinHandle<()>,
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.acceptor.abort();
    }
}

impl Fake {
    async fn start(stall_on_statement: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let shared = Arc::new(Shared {
            accepted: AtomicUsize::new(0),
            statements: AtomicUsize::new(0),
            stall_on_statement: AtomicBool::new(stall_on_statement),
            silent_below: AtomicUsize::new(0),
        });
        let acceptor = tokio::spawn({
            let shared = shared.clone();
            async move {
                while let Ok((socket, _)) = listener.accept().await {
                    let id = shared.accepted.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(serve(socket, id, shared.clone()));
                }
            }
        });
        Self {
            url: format!("postgres://postgres@{addr}/quiet"),
            shared,
            acceptor,
        }
    }

    fn accepted(&self) -> usize {
        self.shared.accepted.load(Ordering::SeqCst)
    }

    fn statements(&self) -> usize {
        self.shared.statements.load(Ordering::SeqCst)
    }

    /// Every connection accepted so far reads and drops everything from now on (the network drops the packets to the connections that
    /// exist); connections accepted later are served.
    fn the_open_connections_go_silent(&self) {
        self.shared
            .silent_below
            .store(self.accepted(), Ordering::SeqCst);
    }
}

/// The highest `$n` of a statement (a statement that declares no parameter types still has this many).
fn highest_placeholder(sql: &str) -> usize {
    let bytes = sql.as_bytes();
    let mut highest = 0;
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'$' {
            let digits: String = sql[at + 1..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            highest = highest.max(digits.parse().unwrap_or(0));
        }
        at += 1;
    }
    highest
}

fn message(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&((body.len() + 4) as i32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// A server that accepts any startup, prepares and runs any statement without result rows, and (per `Shared`) stops answering.
async fn serve(mut socket: TcpStream, id: usize, shared: Arc<Shared>) {
    let mut len = [0_u8; 4];
    if socket.read_exact(&mut len).await.is_err() {
        return;
    }
    let mut startup = vec![0_u8; (i32::from_be_bytes(len) as usize).saturating_sub(4)];
    if socket.read_exact(&mut startup).await.is_err() {
        return;
    }
    let hello = [
        b'R', 0, 0, 0, 8, 0, 0, 0, 0, //
        b'Z', 0, 0, 0, 5, b'I',
    ];
    if socket.write_all(&hello).await.is_err() {
        return;
    }
    let mut stalled = false;
    let mut parameters: HashMap<Vec<u8>, Vec<u32>> = HashMap::new();
    loop {
        let mut tag = [0_u8; 1];
        if socket.read_exact(&mut tag).await.is_err() {
            return;
        }
        let mut len = [0_u8; 4];
        if socket.read_exact(&mut len).await.is_err() {
            return;
        }
        let mut body = vec![0_u8; (i32::from_be_bytes(len) as usize).saturating_sub(4)];
        if socket.read_exact(&mut body).await.is_err() {
            return;
        }
        if tag[0] == b'X' {
            return;
        }
        if stalled || shared.silent_below.load(Ordering::SeqCst) > id {
            continue; // read and dropped: nobody answers
        }
        let reply: Vec<u8> = match tag[0] {
            // Parse: statement name, SQL, number of declared parameter types, the types
            b'P' => {
                let name_end = body.iter().position(|b| *b == 0).unwrap_or(0);
                let rest = &body[name_end + 1..];
                let sql_end = rest.iter().position(|b| *b == 0).unwrap_or(0);
                let sql = String::from_utf8_lossy(&rest[..sql_end]).to_string();
                let after = &rest[sql_end + 1..];
                let declared = usize::from(u16::from_be_bytes([after[0], after[1]]));
                let mut oids: Vec<u32> = (0..declared)
                    .map(|i| {
                        u32::from_be_bytes(after[2 + 4 * i..6 + 4 * i].try_into().expect("4 bytes"))
                    })
                    .collect();
                if oids.is_empty() {
                    oids = vec![25; highest_placeholder(&sql)];
                }
                if !sql.trim_start().to_ascii_uppercase().starts_with("SET ") {
                    shared.statements.fetch_add(1, Ordering::SeqCst);
                    if shared.stall_on_statement.load(Ordering::SeqCst) {
                        stalled = true;
                        continue;
                    }
                }
                parameters.insert(body[..name_end].to_vec(), oids);
                message(b'1', &[])
            }
            // Describe: a statement is answered with its parameters and "no data", a portal with "no data"
            b'D' => {
                let mut out = Vec::new();
                if body.first() == Some(&b'S') {
                    let name = body[1..].split(|b| *b == 0).next().unwrap_or(&[]);
                    let oids = parameters.get(name).cloned().unwrap_or_default();
                    let mut described = (oids.len() as i16).to_be_bytes().to_vec();
                    for oid in oids {
                        described.extend_from_slice(&oid.to_be_bytes());
                    }
                    out.extend(message(b't', &described));
                }
                out.extend(message(b'n', &[]));
                out
            }
            b'B' => message(b'2', &[]),
            b'E' => message(b'C', b"SELECT 0\0"),
            b'S' => message(b'Z', b"I"),
            b'C' => message(b'3', &[]),
            b'Q' => {
                let sql = String::from_utf8_lossy(&body).to_ascii_uppercase();
                if !sql.trim_start().starts_with("SET ") {
                    shared.statements.fetch_add(1, Ordering::SeqCst);
                    if shared.stall_on_statement.load(Ordering::SeqCst) {
                        stalled = true;
                        continue;
                    }
                }
                let mut out = message(b'C', b"SELECT 0\0");
                out.extend(message(b'Z', b"I"));
                out
            }
            _ => continue,
        };
        if socket.write_all(&reply).await.is_err() {
            return;
        }
    }
}

/// An event the test waits for; the bound is the failure message's, not an assertion about speed.
async fn wait_for(what: &str, mut happened: impl FnMut() -> bool) {
    for _ in 0..4000 {
        if happened() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("never happened within 20 s: {what}");
}

fn access_on(fake: &Fake, size: usize) -> (PgPool, Arc<PgClusterAccess>) {
    let pool = PgPool::build(&common::config(&fake.url, size)).expect("the pool");
    let access = Arc::new(PgClusterAccess::new(pool.clone()));
    (pool, access)
}

/// Premise of the whole file: this endpoint completes a connect and answers a call (the plain tier now holds a handed-out connection).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa_the_quiet_endpoint_completes_a_connect_and_answers_a_call_and_the_connection_goes_back()
{
    let fake = Fake::start(false).await;
    let (pool, access) = access_on(&fake, 4);
    let answer = tokio::time::timeout(
        Duration::from_secs(20),
        access.account_standing(Uuid::new_v4()),
    )
    .await
    .expect("the call is answered by the quiet endpoint");
    assert!(answer.is_ok(), "{answer:?}");
    assert_eq!(fake.accepted(), 1);
    assert_eq!(
        (pool.stats().size, pool.stats().idle),
        (1, 1),
        "a connection was handed out and returned: the plain tier can see a handed-out connection"
    );
}

/// A call dropped while its statement is unanswered (the session tick's bound): the connection is closed with it (no place of the pool
/// is held), and the next call needs a NEW connection. Plants `no_condemn` (the connection would go back: size 1) and `reuse`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa_a_call_dropped_under_an_unanswered_statement_leaves_no_connection_and_the_next_call_dials_a_new_one()
 {
    let fake = Fake::start(true).await;
    let (pool, access) = access_on(&fake, 4);
    for round in 1..=3_usize {
        let call = tokio::spawn({
            let access = access.clone();
            async move { access.account_standing(Uuid::new_v4()).await }
        });
        wait_for("the statement reached the silent end", || {
            fake.statements() >= round
        })
        .await;
        assert_eq!(
            fake.accepted(),
            round,
            "round {round}: one connection per round: the stalled one was not handed out again"
        );
        call.abort();
        let _ = call.await; // the future is dropped when this returns
        assert_eq!(
            pool.stats().size,
            0,
            "round {round}: the dropped call closed its connection, it holds no place of the pool"
        );
    }
}

/// A connection that went silent while it sat IDLE in the pool is verified away: the next call is answered on a new connection. Plants
/// `fast` (the `Verified` recycle becomes `Fast`: the statement would be sent into the silence) and `reuse`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa_a_connection_that_went_silent_while_idle_is_not_handed_out_again() {
    let fake = Fake::start(false).await;
    let (pool, access) = access_on(&fake, 4);
    let first = tokio::time::timeout(
        Duration::from_secs(20),
        access.account_standing(Uuid::new_v4()),
    )
    .await
    .expect("the first call is answered");
    assert!(first.is_ok(), "{first:?}");
    assert_eq!((pool.stats().size, pool.stats().idle), (1, 1));
    fake.the_open_connections_go_silent();
    // the second call: the idle connection is asked (the recycle's empty query), nobody answers, it is replaced; the new one is served
    let second = tokio::time::timeout(
        Duration::from_secs(20),
        access.account_standing(Uuid::new_v4()),
    )
    .await
    .expect("the second call is answered: the silent connection was not handed out");
    assert!(second.is_ok(), "{second:?}");
    assert_eq!(
        fake.accepted(),
        2,
        "the second call ran on a NEW connection, the silent one was replaced"
    );
}
