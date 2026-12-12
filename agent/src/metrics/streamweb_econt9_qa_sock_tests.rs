//! QA of VEZHA-208 E-CONT-9 (run8-agent-econt9-qa): what the order of the poll, the start of a cursor by the engine's clock and the
//! stale-entry bounds do under churn, slow engines, flapping containers and two clocks that disagree.
//!
//! The dev's fake engine (`Fake`) can hang a container's log read but cannot make one SLOW, give the list and the log answers
//! different clocks, or write lines as the (virtual) time goes on, so this file has an engine of its own, [`QEngine`] (the same
//! wire format: it builds its answers with the dev's `log_answer`), and a rig, [`Q`], that runs `reconcile` and
//! `poll_and_snapshot` of the REAL `StreamWebState` exactly as the loop of the collector does (a poll, then 60 s of sleep).
//!
//! Most tests run on a paused clock: the engine's own clock is the real time at the start plus the virtual time that has passed,
//! so a line is written "every second" of virtual time. No wall-clock threshold anywhere. Tests print `ECONT9QA ...` rows; the
//! rows are the evidence quoted in TESTING.md.
//!
//! `#[ignore]`d tests named `econt9qa_repro_*` FAIL today on purpose (they are the acceptance tests of a finding); the pins
//! (`econt9qa_pin_*`) hold today's behaviour so that a change of it is noticed.

use super::*;

use std::collections::{BTreeMap, BTreeSet};

// ---- an engine that can be slow, and has a clock of its own for the list and for the logs -----------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// The log answer comes at once.
    Answer,
    /// The log answer comes after this many (virtual) seconds.
    Slow(u64),
    /// The log request is accepted and never answered.
    Hang,
    /// The log request is answered at once with an error status (E-CONT-10 QA).
    Fail,
    /// The log request is accepted and the connection is dropped without an answer (E-CONT-10 QA).
    Drop,
}

#[derive(Clone)]
struct QCont {
    name: String,
    id: String,
    mode: Mode,
    /// The engine's clock (the clock of the log answers) when the container started writing: a line a second from then on.
    born: i64,
}

fn qcont(name: &str, mode: Mode, born: i64) -> QCont {
    QCont {
        name: name.to_string(),
        id: format!("qa9id{name}"),
        mode,
        born,
    }
}

struct QEngine {
    conts: Vec<QCont>,
    /// Seconds added to the engine's clock for the list and the inspects, and for the log answers (their `Date` and the stamps
    /// of the lines): the same clock when equal.
    list_skew: i64,
    log_skew: i64,
    /// Whether the answers of the list/inspect and of the logs carry a `Date` header.
    list_date: bool,
    log_date: bool,
    /// The list is not answered (the connection is dropped).
    list_fails: bool,
    base: i64,
    t0: tokio::time::Instant,
    /// The names of the log reads that STARTED, in order; and of the ones that were answered (the client was still there).
    started: Vec<String>,
    answered: Vec<String>,
    lists: u64,
    /// What the list says for `Created` instead of the integer (E-CONT-10 QA: every shape the field could have); `None`: the integer.
    created_override: Option<serde_json::Value>,
}

impl QEngine {
    /// The engine's clock: the real time at its start plus the time that has passed since (virtual on a paused clock).
    fn clock(&self) -> i64 {
        self.base
            + tokio::time::Instant::now()
                .duration_since(self.t0)
                .as_secs() as i64
    }
}

async fn q_serve(mut stream: UnixStream, engine: Arc<Mutex<QEngine>>) {
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
    let (mut hang, mut delay, mut who) = (false, None::<Duration>, None::<String>);
    let reply: Option<(u16, Vec<u8>, Option<i64>)> = {
        let mut e = engine.lock().unwrap();
        let now = e.clock();
        if path == "/containers/json" {
            e.lists += 1;
            if e.list_fails {
                None
            } else {
                let list: Vec<_> = e
                    .conts
                    .iter()
                    .map(|c| {
                        let mut item = serde_json::json!({
                            "Id": c.id, "Image": "nginx:alpine",
                            "Names": [format!("/{}", c.name)], "Labels": {},
                            // the engine's clock when the container was created (E-CONT-10): the real list has it. `born` is on the
                            // clock of the logs, the list says it on its own (E-CONT-10 QA: the two differ when the skews do)
                            "Created": c.born - e.log_skew + e.list_skew
                        });
                        if let Some(shape) = &e.created_override {
                            item["Created"] = shape.clone();
                        }
                        item
                    })
                    .collect();
                Some((
                    200,
                    serde_json::to_vec(&list).unwrap(),
                    e.list_date.then_some(now + e.list_skew),
                ))
            }
        } else if let Some(rest) = path.strip_prefix("/containers/") {
            let (id, tail) = rest.split_once('/').unwrap_or((rest, ""));
            let found = e.conts.iter().find(|c| c.id == id).cloned();
            match (found, tail.split('?').next().unwrap_or("")) {
                (Some(c), "json") => Some((
                    200,
                    serde_json::to_vec(&serde_json::json!({
                        "Id": c.id, "Config": {"Tty": false, "Cmd": [], "Env": []}, "Mounts": []
                    }))
                    .unwrap(),
                    e.list_date.then_some(now + e.list_skew),
                )),
                (Some(c), "logs") => {
                    e.started.push(c.name.clone());
                    who = Some(c.name.clone());
                    match c.mode {
                        Mode::Hang => hang = true,
                        Mode::Slow(s) => delay = Some(Duration::from_secs(s)),
                        Mode::Answer | Mode::Fail | Mode::Drop => {}
                    }
                    let log_now = now + e.log_skew;
                    let since = query_of(&path)
                        .get("since")
                        .map_or((0, 0), |s| parse_since(s));
                    let from = since.0.max(c.born);
                    let lines: Vec<LogLine> = (from..=log_now)
                        .filter(|ts| (*ts, 0u32) >= since)
                        .map(|ts| LogLine {
                            ts,
                            ns: 0,
                            stream: 1,
                            text: clf((ts - c.born) as usize).trim_end().to_string(),
                        })
                        .collect();
                    let cont = Cont {
                        id: c.id.clone(),
                        name: c.name.clone(),
                        inspect: Inspect::Tty(false),
                        content: Content::Lines {
                            tty: false,
                            lines: Arc::new(lines),
                        },
                    };
                    let (status, body) = log_answer(&cont, &path, false, false);
                    match c.mode {
                        Mode::Fail => Some((
                            500,
                            br#"{"message":"the log driver failed"}"#.to_vec(),
                            e.log_date.then_some(log_now),
                        )),
                        Mode::Drop => None,
                        _ => Some((status, body, e.log_date.then_some(log_now))),
                    }
                }
                _ => Some((404, br#"{"message":"no such container"}"#.to_vec(), None)),
            }
        } else {
            Some((404, br#"{"message":"page not found"}"#.to_vec(), None))
        }
    };
    let Some((status, body, date)) = reply else {
        return; // the connection is dropped
    };
    if hang || delay.is_some() {
        let mut wait: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> = match delay
        {
            Some(d) => Box::pin(tokio::time::sleep(d)),
            None => Box::pin(std::future::pending::<()>()),
        };
        loop {
            tokio::select! {
                _ = &mut wait => break,
                r = stream.read(&mut buf) => {
                    // the client went away (the poll's deadline dropped the read, or the call timeout fired)
                    if !matches!(r, Ok(n) if n > 0) {
                        return;
                    }
                }
            }
        }
    }
    if let Some(name) = who {
        engine.lock().unwrap().answered.push(name);
    }
    let date = date
        .map(|d| format!("Date: {}\r\n", http_date(d)))
        .unwrap_or_default();
    let head = format!(
        "HTTP/1.1 {status} X\r\n{date}Content-Length: {}\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    for piece in body.chunks(256 * 1024) {
        if stream.write_all(piece).await.is_err() {
            return;
        }
    }
    while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
}

/// What one cycle did: the log reads that started (names, in order), the ones that were answered, the containers that published,
/// and how long the poll took.
struct Cy {
    started: Vec<String>,
    answered: BTreeSet<String>,
    published: BTreeSet<String>,
    took: Duration,
}

/// The real collector against a [`QEngine`].
struct Q {
    engine: Arc<Mutex<QEngine>>,
    _dir: tempfile::TempDir,
    state: StreamWebState,
    snaps: SnapshotCache,
    /// The 2xx lines counted per container name over all the polls so far.
    counted: BTreeMap<String, i64>,
}

impl Q {
    fn start(conts: Vec<QCont>) -> Self {
        let engine = Arc::new(Mutex::new(QEngine {
            conts,
            list_skew: 0,
            log_skew: 0,
            list_date: true,
            log_date: true,
            list_fails: false,
            base: now_unix_seconds(),
            t0: tokio::time::Instant::now(),
            started: Vec::new(),
            answered: Vec::new(),
            lists: 0,
            created_override: None,
        }));
        let dir = tempfile::tempdir().expect("a temporary directory");
        let listener = UnixListener::bind(dir.path().join("docker.sock")).expect("bind");
        let served = engine.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(q_serve(stream, served.clone()));
            }
        });
        let snaps: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
        let state = StreamWebState::on_socket(
            snaps.clone(),
            &dir.path().join("docker.sock").display().to_string(),
        );
        Self {
            engine,
            _dir: dir,
            state,
            snaps,
            counted: BTreeMap::new(),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut QEngine) -> R) -> R {
        f(&mut self.engine.lock().unwrap())
    }

    fn engine_now(&self) -> i64 {
        self.with(|e| e.clock())
    }

    /// The modes of the containers by index (in the order they were given).
    fn set_modes(&self, modes: &[Mode]) {
        self.with(|e| {
            for (c, m) in e.conts.iter_mut().zip(modes) {
                c.mode = *m;
            }
        });
    }

    fn set_mode(&self, name: &str, mode: Mode) {
        self.with(|e| {
            for c in e.conts.iter_mut().filter(|c| c.name == name) {
                c.mode = mode;
            }
        });
    }

    fn marked(&self) -> BTreeSet<String> {
        self.state
            .timed_out_last
            .iter()
            .map(|k| k.trim_start_matches("container:").to_string())
            .collect()
    }

    /// A reconcile and a poll, as the loop of the collector does them (no sleep: [`Q::idle`]).
    async fn cycle(&mut self) -> Cy {
        let (s0, a0) = self.with(|e| (e.started.len(), e.answered.len()));
        self.state.reconcile().await;
        let began = tokio::time::Instant::now();
        self.state.poll_and_snapshot().await;
        let took = began.elapsed();
        let mut published = BTreeSet::new();
        for entry in self.snaps.lock().unwrap().iter() {
            published.insert(entry.container_name.clone());
            *self
                .counted
                .entry(entry.container_name.clone())
                .or_default() += entry.status_2xx;
        }
        self.with(|e| Cy {
            started: e.started[s0..].to_vec(),
            answered: e.answered[a0..].iter().cloned().collect(),
            published,
            took,
        })
    }

    /// The sleep of the loop between two cycles.
    async fn idle(&self) {
        tokio::time::sleep(Duration::from_secs(CYCLE_SECS)).await;
    }
}

/// A small deterministic generator (xorshift64).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn names(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("web{i:02}")).collect()
}

fn answering(n: usize) -> Vec<QCont> {
    let born = now_unix_seconds();
    names(n)
        .iter()
        .map(|name| qcont(name, Mode::Answer, born))
        .collect()
}

// ---- F-QA8-1: random hangs and answers -------------------------------------------------------------------------------------------

/// The invariant of the order, checked on the real collector for 10 seeds of 40 cycles each (the QA ran 30), twelve containers, each flipping
/// between answering and hanging at random (a hang starts with 12 %, ends with 38 % a cycle): **a container that is not marked and
/// answers is read in the cycle, unless two (or more) containers that hang and are not marked yet are in front of it: the first of
/// those takes its 30 s call timeout, the second is cut by the deadline, and the poll ends at the deadline.** No container is read
/// twice in a cycle, no mark outlives its container.
#[tokio::test(start_paused = true)]
async fn econt9qa_random_flips_an_unmarked_healthy_container_is_read_unless_two_unknown_hung_precede_it(
) {
    let (mut cycles, mut unread_cycles, mut cut_cycles) = (0u32, 0u32, 0u32);
    let mut worst_unread_stretch = 0u32;
    for seed in 1..=10u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let n = 12;
        let mut q = Q::start(answering(n));
        let mut modes = vec![Mode::Answer; n];
        let mut stretch = vec![0u32; n];
        for cycle in 0..40 {
            for m in modes.iter_mut() {
                match (*m, rng.below(100)) {
                    (Mode::Answer, 0..=11) => *m = Mode::Hang,
                    (Mode::Hang, 0..=37) => *m = Mode::Answer,
                    _ => {}
                }
            }
            q.set_modes(&modes);
            let marked = q.marked();
            let unknown_hung = names(n)
                .iter()
                .zip(&modes)
                .filter(|(name, m)| **m == Mode::Hang && !marked.contains(*name))
                .count();
            let cy = q.cycle().await;
            q.idle().await;
            cycles += 1;
            let mut seen = BTreeSet::new();
            for who in &cy.started {
                assert!(
                    seen.insert(who),
                    "seed {seed} cycle {cycle}: {who} read twice: {:?}",
                    cy.started
                );
            }
            assert_eq!(
                cy.published, cy.answered,
                "a container publishes exactly when its read was answered"
            );
            let cut = cy.took >= POLL_DEADLINE;
            cut_cycles += u32::from(cut);
            let mut any_unread = false;
            for (i, name) in names(n).iter().enumerate() {
                if modes[i] == Mode::Hang || marked.contains(name) {
                    continue;
                }
                if cy.answered.contains(name) {
                    stretch[i] = 0;
                } else {
                    any_unread = true;
                    stretch[i] += 1;
                    worst_unread_stretch = worst_unread_stretch.max(stretch[i]);
                    assert!(
                        cut && unknown_hung >= 2,
                        "seed {seed} cycle {cycle}: {name} is healthy and unmarked but was not read, with {unknown_hung} unknown hung \
                         container(s) and a poll of {:?}; started {:?}",
                        cy.took,
                        cy.started
                    );
                }
            }
            unread_cycles += u32::from(any_unread);
            let present: BTreeSet<String> = names(n).into_iter().collect();
            assert!(q.marked().is_subset(&present));
        }
    }
    println!(
        "ECONT9QA random flips: {cycles} cycles, {cut_cycles} cut by the deadline, {unread_cycles} with an unmarked healthy container left unread \
         (always behind two unknown hung ones), worst stretch of unread cycles for one container {worst_unread_stretch}"
    );
}

/// The same invariant while the set of containers changes between cycles (containers appear and disappear, flapping ones among
/// them): the rotation by the cycle number never skips an unmarked healthy container, never reads one twice, and the marks of
/// containers that are gone are gone. (The set changes the size of the group the cycle number is taken modulo.)
#[tokio::test(start_paused = true)]
async fn econt9qa_churn_the_rotation_neither_skips_nor_doubles_a_container() {
    let mut cycles = 0u32;
    for seed in 1..=30u64 {
        let mut rng = Rng(seed.wrapping_mul(0xD1B5_4A32_D192_ED03) | 1);
        let mut present: BTreeMap<String, Mode> = BTreeMap::new();
        let mut next_id = 0u32;
        let mut q = Q::start(Vec::new());
        for cycle in 0..50 {
            // arrivals, departures, flips
            if present.len() < 14 && rng.below(100) < 45 {
                present.insert(format!("web{next_id:03}"), Mode::Answer);
                next_id += 1;
            }
            if present.len() > 3 && rng.below(100) < 30 {
                let k = present
                    .keys()
                    .nth(rng.below(present.len() as u64) as usize)
                    .cloned()
                    .unwrap();
                present.remove(&k);
            }
            for m in present.values_mut() {
                match (*m, rng.below(100)) {
                    (Mode::Answer, 0..=11) => *m = Mode::Hang,
                    (Mode::Hang, 0..=37) => *m = Mode::Answer,
                    _ => {}
                }
            }
            let born = q.engine_now();
            q.with(|e| {
                e.conts = present.iter().map(|(n, m)| qcont(n, *m, born)).collect();
            });
            let marked: BTreeSet<String> = q
                .marked()
                .intersection(&present.keys().cloned().collect())
                .cloned()
                .collect();
            let unknown_hung = present
                .iter()
                .filter(|(n, m)| **m == Mode::Hang && !marked.contains(*n))
                .count();
            let cy = q.cycle().await;
            q.idle().await;
            cycles += 1;
            let mut seen = BTreeSet::new();
            for who in &cy.started {
                assert!(
                    seen.insert(who),
                    "seed {seed} cycle {cycle}: {who} read twice: {:?}",
                    cy.started
                );
            }
            // a container that appeared in this very cycle is read too (it has no mark)
            for (name, m) in &present {
                if *m == Mode::Hang || marked.contains(name) {
                    continue;
                }
                if !cy.answered.contains(name) {
                    assert!(
                        cy.took >= POLL_DEADLINE && unknown_hung >= 2,
                        "seed {seed} cycle {cycle}: {name} skipped with {unknown_hung} unknown hung, poll {:?}, started {:?}",
                        cy.took,
                        cy.started
                    );
                }
            }
            let gone: Vec<_> = q
                .marked()
                .into_iter()
                .filter(|n| !present.contains_key(n))
                .collect();
            assert!(
                gone.is_empty(),
                "seed {seed} cycle {cycle}: marks of containers that left: {gone:?}"
            );
        }
    }
    println!("ECONT9QA churn: {cycles} cycles, no skip, no double read, no stale mark");
}

// ---- F-QA8-1: 2, 3, 5 and 10 hung of 12 ---------------------------------------------------------------------------------------------

/// 2, 3, 5 and 10 containers of 12 hang at once (placed first in key order, last, or spread): how many cycles until every healthy
/// container is read in every cycle, how often each hung one is tried, what a cycle costs. The numbers are the rows of TESTING.md.
/// Asserted: the healthy ones are read in every cycle from cycle `h` on (E-CONT-10, F-QA9-1: ONE hung container is told per cycle,
/// the first of the unmarked whose read runs into its own timeout; the next is cut by the deadline after 15 s, which says nothing,
/// and is first in the next cycle. E-CONT-9 marked every read the deadline cut and told two a cycle, bound `ceil(h / 2) + 1`: the
/// price of not demoting a slow container), and every hung container is tried at least once in any `h` cycles after that (the
/// dev's claim; with the second rotation it is `ceil(h / 2)`, see the printed rows).
#[tokio::test(start_paused = true)]
async fn econt9qa_h_of_12_hung_converge_and_are_all_retried() {
    let n = 12usize;
    for h in [2usize, 3, 5, 10] {
        for placement in ["first", "last", "spread"] {
            let hung: Vec<usize> = match placement {
                "first" => (0..h).collect(),
                "last" => (n - h..n).collect(),
                _ => (0..h).map(|i| i * n / h).collect(),
            };
            let mut q = Q::start(answering(n));
            let mut modes = vec![Mode::Answer; n];
            q.cycle().await;
            q.idle().await;
            for i in &hung {
                modes[*i] = Mode::Hang;
            }
            q.set_modes(&modes);
            let healthy: BTreeSet<String> = (0..n)
                .filter(|i| !hung.contains(i))
                .map(|i| names(n)[i].clone())
                .collect();
            let hung_names: Vec<String> = hung.iter().map(|i| names(n)[*i].clone()).collect();
            let total = 30usize;
            let mut all_read = Vec::new();
            let mut tried: Vec<BTreeSet<String>> = Vec::new();
            let mut took = Vec::new();
            for _ in 0..total {
                let cy = q.cycle().await;
                q.idle().await;
                all_read.push(healthy.is_subset(&cy.answered));
                tried.push(
                    cy.started
                        .iter()
                        .filter(|s| hung_names.contains(s))
                        .cloned()
                        .collect(),
                );
                took.push(cy.took.as_secs());
            }
            let converged = (0..total)
                .find(|c| all_read[*c..].iter().all(|r| *r))
                .expect("converges");
            let mut max_gap = 0usize;
            for name in &hung_names {
                let mut last = converged;
                for (c, t) in tried.iter().enumerate().skip(converged) {
                    if t.contains(name) {
                        max_gap = max_gap.max(c - last);
                        last = c;
                    }
                }
                max_gap = max_gap.max(total - last);
            }
            let first_unknown_cost: Vec<u64> = took.iter().take(converged + 1).copied().collect();
            println!(
                "ECONT9QA {h} of 12 hung, {placement}: healthy read in every cycle from cycle {} (bound {}), a hung container is retried at least every {max_gap} cycles after that (h = {h}); polls of the first cycles {first_unknown_cost:?} s, steady poll {} s",
                converged + 1,
                h,
                took.last().unwrap(),
            );
            assert!(
                converged < h,
                "{h} {placement}: converged at {}",
                converged + 1
            );
            assert!(
                max_gap <= h,
                "{h} {placement}: a hung container waited {max_gap} cycles"
            );
        }
    }
}

// ---- F-QA8-1: a container that alternates ------------------------------------------------------------------------------------------

/// A container that hangs for `p` cycles and answers for `p` cycles, among twelve of which `k` are hung for good: how often is it
/// read in the cycles in which it answers, and how long can it answer without being read (it sits in the last group, behind the
/// hung ones, after every hang, until the rotation puts it in the first two places there)?
#[tokio::test(start_paused = true)]
async fn econt9qa_a_container_that_alternates_hang_and_answer() {
    let n = 12usize;
    for k in [0usize, 2, 5] {
        for p in [1u64, 3] {
            // the alternating one is web06; the constantly hung ones are the first k other containers
            let flap = 6usize;
            let steady: Vec<usize> = (0..n).filter(|i| *i != flap).take(k).collect();
            let mut q = Q::start(answering(n));
            let flap_name = names(n)[flap].clone();
            let (mut answering_cycles, mut read, mut stretch, mut worst) = (0u32, 0u32, 0u32, 0u32);
            let total = 40u64;
            for c in 0..total {
                let mut modes = vec![Mode::Answer; n];
                for i in &steady {
                    modes[*i] = Mode::Hang;
                }
                let hangs = (c / p) % 2 == 0;
                if hangs {
                    modes[flap] = Mode::Hang;
                }
                q.set_modes(&modes);
                let cy = q.cycle().await;
                q.idle().await;
                if c >= 6 && !hangs {
                    answering_cycles += 1;
                    if cy.answered.contains(&flap_name) {
                        read += 1;
                        stretch = 0;
                    } else {
                        stretch += 1;
                        worst = worst.max(stretch);
                    }
                }
            }
            println!(
                "ECONT9QA a container hung {p} cycles / answering {p} cycles, {k} others hung for good: read in {read} of {answering_cycles} cycles in which it answered, longest run of answering cycles without a read {worst}"
            );
            if k == 0 {
                assert_eq!(
                    read, answering_cycles,
                    "alone it is read whenever it answers"
                );
            }
        }
    }
}

// ---- F-QA8-1: a slow engine ------------------------------------------------------------------------------------------------------

/// What `visit_order` + the shared deadline do when the engine is SLOW but nothing hangs: twelve containers, each log read takes
/// `L` seconds (the whole poll would take 12 L; the deadline is 45 s, so only 45 / L of them fit). Per L: how many containers were
/// read at least once in 30 cycles, the longest stretch of cycles a container went unread, how many containers carry the mark of a
/// timed-out read at the end although none of them ever hung (the read that the deadline cuts in flight is marked).
#[tokio::test(start_paused = true)]
async fn econt9qa_a_slow_engine_measure() {
    let n = 12usize;
    for l in [1u64, 3, 4, 5, 10, 15, 25] {
        let mut q = Q::start(answering(n));
        q.set_modes(&vec![Mode::Slow(l); n]);
        let total = 30usize;
        let mut reads: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut per_cycle = Vec::new();
        for c in 0..total {
            let cy = q.cycle().await;
            q.idle().await;
            per_cycle.push(cy.answered.len());
            for name in &cy.answered {
                reads.entry(name.clone()).or_default().push(c);
            }
        }
        let never = names(n)
            .iter()
            .filter(|name| !reads.contains_key(*name))
            .count();
        let worst_gap = names(n)
            .iter()
            .map(|name| match reads.get(name) {
                None => total,
                Some(cs) => {
                    let mut gap = cs[0];
                    for w in cs.windows(2) {
                        gap = gap.max(w[1] - w[0] - 1);
                    }
                    gap.max(total - 1 - cs[cs.len() - 1])
                }
            })
            .max()
            .unwrap();
        println!(
            "ECONT9QA slow engine, {l} s a read, 12 containers: answered per cycle {:?}..., never read in 30 cycles: {never}, longest unread stretch {worst_gap} cycles, marked at the end (none ever hung): {}",
            &per_cycle[..6.min(per_cycle.len())],
            q.marked().len()
        );
    }
}

/// ACCEPTANCE of F-QA9-1 (FIXED in E-CONT-10; un-ignored, 701.1: only the `#[ignore]` and the "fails today" wording went): an engine
/// whose log reads take 10 s each is slow, not hung. Twelve containers cannot all be read in a 45 s poll, but with the cycles going
/// on every container should be read now and then: the turn of the order should give each its place. In E-CONT-9 the container
/// that the deadline cut in flight was marked "timed out" and went last, the containers that were not reached were unmarked and
/// kept the front, so the same four were read in every cycle and the other eight never.
#[tokio::test(start_paused = true)]
async fn econt9qa_repro_a_slow_engine_starves_containers_for_ever() {
    let n = 12usize;
    let mut q = Q::start(answering(n));
    q.set_modes(&vec![Mode::Slow(10); n]);
    let mut read: BTreeSet<String> = BTreeSet::new();
    for _ in 0..30 {
        let cy = q.cycle().await;
        q.idle().await;
        read.extend(cy.answered);
    }
    assert_eq!(read.len(), n, "read at least once in 30 cycles: {read:?}");
}

/// One healthy container whose read takes 25 s (slow, under the 30 s call timeout) among twelve, with `k` hung ones: it is demoted
/// the first time a hung container takes the time before it (it is cut in flight at 45 s) and then waits in the last group.
/// How often is it read? (The same containers without the hung ones: always.)
#[tokio::test(start_paused = true)]
async fn econt9qa_a_slow_healthy_container_among_hung_ones() {
    let n = 12usize;
    for k in [0usize, 1, 2, 5] {
        let slow = 7usize;
        let hung: Vec<usize> = (0..n).filter(|i| *i != slow).take(k).collect();
        let mut q = Q::start(answering(n));
        let mut modes = vec![Mode::Answer; n];
        modes[slow] = Mode::Slow(25);
        for i in &hung {
            modes[*i] = Mode::Hang;
        }
        q.set_modes(&modes);
        let name = names(n)[slow].clone();
        let (mut reads, mut worst, mut stretch, mut demoted) = (0u32, 0u32, 0u32, 0u32);
        let total = 40u32;
        for _ in 0..total {
            let cy = q.cycle().await;
            q.idle().await;
            demoted += u32::from(q.marked().contains(&name));
            if cy.answered.contains(&name) {
                reads += 1;
                stretch = 0;
            } else {
                stretch += 1;
                worst = worst.max(stretch);
            }
        }
        println!(
            "ECONT9QA a healthy container with a 25 s read, {k} hung others: read in {reads} of {total} cycles, longest stretch unread {worst}, marked as timed out after {demoted} cycles"
        );
        if k == 0 {
            assert_eq!(reads, total);
        }
    }
}

// ---- F-QA8-2: the start of a cursor -------------------------------------------------------------------------------------------------

/// A new container that started `lag` seconds before the reconcile that lists it for the first time: its lines are one a second;
/// how many of them are counted? (The cursor starts one window, 60 s, behind the engine's clock, so a container that is listed
/// more than a window after it started loses the first lines; the cycle is a poll plus 60 s of sleep, so the poll's own time is
/// what the window does not cover.) And for a container that is RE-CREATED (the same name, a new id): since E-CONT-10 (F-QA9-2) its
/// cursor starts at its creation, a window behind at the most, like a new key's; in E-CONT-9 it started at the engine's NOW and
/// lost every line it wrote before the reconcile that found it.
#[tokio::test(start_paused = true)]
async fn econt9qa_pin_the_first_lines_of_a_container_that_is_listed_late() {
    // B (or the re-created container) is created one second into the first poll, which takes `d` seconds; it is first listed by the
    // next reconcile, d + 60 s after the first one; its lines are one a second
    let mut rows = Vec::new();
    // the poll of the first cycle takes d seconds: one container with a read of d s (under the 30 s call timeout), or, for 45, two
    // that hang (the first ends at its own 30 s timeout, the second at the 45 s deadline)
    for d in [0u64, 10, 29, 45] {
        for recreate in [false, true] {
            let born = now_unix_seconds();
            let mut first = vec![qcont("web00", Mode::Slow(d), born)];
            if d == 45 {
                first = vec![
                    qcont("web00", Mode::Hang, born),
                    qcont("web02", Mode::Hang, born),
                ];
            }
            let mut q = Q::start(first);
            let engine = q.engine.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let mut e = engine.lock().unwrap();
                let now = e.clock();
                if recreate {
                    for c in e.conts.iter_mut().filter(|c| c.name == "web00") {
                        *c = QCont {
                            id: "qa9idnew".into(),
                            ..qcont("web00", Mode::Answer, now)
                        };
                    }
                } else {
                    e.conts.push(qcont("web01", Mode::Answer, now));
                }
            });
            q.cycle().await;
            q.idle().await;
            q.set_mode("web00", Mode::Answer);
            q.set_mode("web02", Mode::Answer);
            let who = if recreate { "web00" } else { "web01" };
            let before = q.counted.get(who).copied().unwrap_or(0);
            let born_b = born + 1;
            for _ in 0..2 {
                q.cycle().await;
                q.idle().await;
            }
            // the last cycle read at this instant of the engine's clock (everything answers at once by now)
            let last_read = q.engine_now() - CYCLE_SECS as i64;
            let counted = q.counted.get(who).copied().unwrap_or(0) - before;
            let lossless = last_read - born_b + 1;
            rows.push((d, recreate, lossless - counted));
            // E-CONT-10 (F-QA9-2): a re-created container is read from its creation, one window back at the most, as a new key
            // is (the engine's list says when it was created): both lose only what is older than the window. (E-CONT-9: the
            // re-created one lost `d + 59`, everything before the reconcile that found it.)
            let expected = (d as i64 - 1).max(0);
            assert!(
                (lossless - counted - expected).abs() <= 1,
                "poll {d} s, re-created {recreate}: lost {} lines, expected about {expected}",
                lossless - counted
            );
        }
    }
    println!("ECONT9QA lines lost by (poll seconds d, re-created?) = {rows:?}");
}

/// The two clocks of the engine disagree: the `Date` of the list says one thing and the `Date` of the log answers another. The
/// cursor of a NEW container starts from the list's clock, every later one from the log answers' clock. Counted lines of a
/// container that wrote 30 lines (one a second, the last one at the first read) before it was first listed, per pair
/// (list skew, log skew); every row is deterministic. The pin says which clock the start trusts.
#[tokio::test(start_paused = true)]
async fn econt9qa_pin_which_clock_starts_a_new_container_when_the_list_and_the_logs_differ() {
    let mut rows = Vec::new();
    for (list_skew, log_skew) in [
        (0i64, 0i64),
        (0, 300),
        (300, 0),
        (0, -300),
        (-300, 0),
        (10, 0),
        (30, 0),
        (59, 0),
        (60, 0),
        (61, 0),
        (90, 0),
        (0, 90),
        (-90, 0),
        (0, -90),
    ] {
        let base = now_unix_seconds();
        let mut q = Q::start(vec![qcont("web00", Mode::Answer, base + log_skew - 30)]);
        q.with(|e| {
            e.list_skew = list_skew;
            e.log_skew = log_skew;
        });
        // 30 s later in the engine's time the container has written 30 lines before the first read
        tokio::time::sleep(Duration::from_secs(30)).await;
        q.cycle().await;
        q.idle().await;
        q.cycle().await;
        let counted = q.counted.get("web00").copied().unwrap_or(0);
        // a lossless reader: one line a second from the birth (base - 30) to the second read (base + 90)
        let lost = 121 - counted;
        rows.push((list_skew, log_skew, lost));
        let expected = (list_skew - log_skew).clamp(0, 60);
        assert!(
            (lost - expected).abs() <= 1,
            "list skew {list_skew}, log skew {log_skew}: lost {lost}, expected about {expected}"
        );
    }
    println!("ECONT9QA (list skew, log skew, lines lost) = {rows:?}");
}

// ---- F-QA8-4: stale entries ----------------------------------------------------------------------------------------------------------

/// A paused-clock table of the stale bounds: (failures, minutes since the last good list, entries dropped?). The bound is five
/// failed lists in a row AND ten minutes; the failures are made at the times given.
#[tokio::test(start_paused = true)]
async fn econt9qa_the_stale_bounds_at_their_edges() {
    // (failures, spacing in seconds between them, expect dropped)
    let cases: [(u32, u64, bool); 10] = [
        (4, 11 * 60 / 4, false), // 4 failures, 11 minutes: one short of the count
        (5, 9 * 60 / 5, false),  // 5 failures, 9 minutes: one minute short of the age
        (5, 10 * 60 / 5, true),  // 5 failures, 10 minutes (the last at exactly the age)
        (6, 10 * 60 / 6, true),  // 6 failures, 10 minutes
        (5, 10 * 60 / 5 + 1, true),
        (5, (10 * 60 - 1) / 5, false), // the age less a second at the fifth failure
        (50, 11, false),               // fifty quick failures (9 min 10 s)
        (60, 10, true),                // sixty quick failures, 10 minutes exactly
        (1, 3600, false),              // one failure an hour late
        (2, 3600, false),              // two an hour apart: failure count 2
    ];
    let mut rows = Vec::new();
    for (failures, spacing, expect_dropped) in cases {
        let mut q = Q::start(answering(3));
        q.state.reconcile().await;
        assert_eq!(q.state.containers.len(), 3);
        q.with(|e| e.list_fails = true);
        let mut dropped_at = None;
        for i in 1..=failures {
            tokio::time::sleep(Duration::from_secs(spacing)).await;
            q.state.reconcile().await;
            if q.state.containers.is_empty() && dropped_at.is_none() {
                dropped_at = Some(i);
            }
        }
        rows.push((failures, spacing, failures as u64 * spacing, dropped_at));
        assert_eq!(
            dropped_at.is_some(),
            expect_dropped,
            "{failures} failures {spacing} s apart ({} s in all): dropped at {dropped_at:?}",
            failures as u64 * spacing
        );
    }
    println!("ECONT9QA stale (failures, spacing s, total s, dropped at failure) = {rows:?}");
}

/// A list that keeps failing while a container is really removed, and a good list in between, and the counters: the entry of the
/// removed container stays (its reads are refused: 404) until the entries are dropped, the drop happens once and takes every entry
/// and every mark with it, and after it the next failures do nothing (no second warning, no second count).
#[tokio::test(start_paused = true)]
async fn econt9qa_a_removed_container_and_a_failing_list() {
    let mut q = Q::start(answering(3));
    q.cycle().await;
    q.idle().await;
    assert_eq!(q.state.containers.len(), 3);
    // web01 is really removed while the list fails
    q.with(|e| {
        e.list_fails = true;
        e.conts.retain(|c| c.name != "web01");
    });
    let before = log_stale_entries_dropped();
    let mut entries = Vec::new();
    for _ in 0..14 {
        q.cycle().await;
        q.idle().await;
        entries.push(q.state.containers.len());
    }
    println!("ECONT9QA entries per failed cycle (a cycle is 60 s): {entries:?}");
    assert_eq!(entries[..8], [3; 8], "kept for the first eight cycles");
    assert!(entries.contains(&0), "dropped in the end");
    let first_zero = entries.iter().position(|e| *e == 0).unwrap();
    assert!(entries[first_zero..].iter().all(|e| *e == 0));
    assert!(log_stale_entries_dropped() >= before + 3);
    assert!(q.state.timed_out_last.is_empty());
    // the list answers: the two remaining containers are new, one window behind
    q.with(|e| e.list_fails = false);
    q.cycle().await;
    assert_eq!(q.state.containers.len(), 2);
}

/// Many entries (1 000; `ECONT9QA_ENTRIES=10000` for the QA's run): the memory they hold, the time of the drop, the time of the order
/// of a poll over them and of a reconcile that finds them all. Real time, a real runtime: every inspect goes over the socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn econt9qa_many_entries_are_dropped_at_once_and_cheaply() {
    fn rss_kb() -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("VmRSS:"))
                    .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
            })
            .unwrap_or(0)
    }
    let n = std::env::var("ECONT9QA_ENTRIES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1_000usize);
    let born = now_unix_seconds();
    let conts: Vec<QCont> = (0..n)
        .map(|i| qcont(&format!("web{i:05}"), Mode::Answer, born))
        .collect();
    let mut q = Q::start(conts);
    let rss0 = rss_kb();
    let t = std::time::Instant::now();
    q.state.reconcile().await;
    let first = t.elapsed();
    assert_eq!(q.state.containers.len(), n);
    let rss1 = rss_kb();
    let t = std::time::Instant::now();
    q.state.reconcile().await;
    let again = t.elapsed();
    // the order of a poll over 10 000 containers
    let marks: Vec<(String, bool)> = (0..n)
        .map(|i| (format!("container:web{i:05}"), i % 7 == 0))
        .collect();
    let marks_ref: Vec<(&str, bool)> = marks.iter().map(|(k, h)| (k.as_str(), *h)).collect();
    let t = std::time::Instant::now();
    let order = visit_order(
        &marks_ref,
        &Rotation {
            healthy: Some("container:web05000".to_string()),
            hung: None,
        },
    );
    let order_time = t.elapsed();
    assert_eq!(order.len(), n);
    // the drop
    q.state.timed_out_last = marks.iter().filter(|m| m.1).map(|m| m.0.clone()).collect();
    q.with(|e| e.list_fails = true);
    q.state.last_good_list =
        Some(tokio::time::Instant::now() - STALE_ENTRY_MAX_AGE - Duration::from_secs(1));
    q.state.failed_lists = MAX_FAILED_LISTS - 1;
    let before = log_stale_entries_dropped();
    let t = std::time::Instant::now();
    q.state.note_list_failed();
    let drop_time = t.elapsed();
    assert!(q.state.containers.is_empty() && q.state.timed_out_last.is_empty());
    assert!(log_stale_entries_dropped() >= before + n as u64);
    println!(
        "ECONT9QA {n} entries: RSS +{} KiB ({} B an entry), first reconcile {first:?}, second reconcile {again:?}, visit_order {order_time:?}, drop {drop_time:?}",
        rss1.saturating_sub(rss0),
        rss1.saturating_sub(rss0) * 1024 / n as u64
    );
}

/// A container whose log holds lines from long before the first poll: only the last window (60 s) is counted, the older lines are
/// not (the view is of the last minute; accepted, and documented here as a pin: 600 lines are there, 61 are counted).
#[tokio::test(start_paused = true)]
async fn econt9qa_pin_lines_older_than_the_first_window_are_not_counted() {
    let base = now_unix_seconds();
    let mut q = Q::start(vec![qcont("web00", Mode::Answer, base - 600)]);
    q.cycle().await;
    let counted = q.counted["web00"];
    println!("ECONT9QA a log of 601 lines, the first poll counts {counted}");
    assert!((60..=62).contains(&counted), "{counted}");
}

/// An engine that gives NO `Date` anywhere falls back to the agent's clock (documented, E-CONT-9): the first read of a new container
/// whose engine clock is `skew` seconds off, and which wrote one line a second for the 20 s before. A clock more than 40 s BEHIND
/// loses the lines older than the agent's window (`-40 - skew` of them); a clock ahead loses nothing on the FIRST read (the lines
/// that the agent's clock calls the future are counted; what an ahead clock costs later, the repeated lines, is E-CONT-7's table).
/// A pin of what the fallback costs, so that nobody mistakes it for the engine-clock start.
#[tokio::test(start_paused = true)]
async fn econt9qa_pin_the_first_read_of_an_engine_without_a_date_and_with_a_skewed_clock() {
    let mut rows = Vec::new();
    for skew in [-120i64, -60, -45, -40, -30, 0, 30, 120] {
        let base = now_unix_seconds();
        let mut q = Q::start(vec![qcont("web00", Mode::Answer, base + skew - 20)]);
        q.with(|e| {
            e.list_skew = skew;
            e.log_skew = skew;
            e.list_date = false;
            e.log_date = false;
        });
        q.cycle().await;
        let counted = q.counted.get("web00").copied().unwrap_or(0);
        rows.push((skew, counted));
    }
    println!("ECONT9QA no Date, first read of 21 lines, (engine skew, counted) = {rows:?}");
    for (skew, counted) in &rows {
        let expect = if *skew < -40 {
            (21 + (*skew + 40)).max(0)
        } else {
            21
        };
        assert!(
            (counted - expect).abs() <= 1,
            "skew {skew}: counted {counted}, expected about {expect}"
        );
    }
}

/// The WARN of the stale drop, once per drop (no flood): the child process of the next test.
#[tokio::test(start_paused = true)]
async fn econt9qa_child_the_drop_warns_once() {
    if std::env::var("ECONT9QA_WARN_CHILD").is_err() {
        return;
    }
    let (_guard, log) = capture_logs();
    let mut q = Q::start(answering(3));
    q.state.reconcile().await;
    assert_eq!(q.state.containers.len(), 3);
    for round in 1..=2 {
        q.with(|e| e.list_fails = true);
        // sixty failed lists, a minute apart: the drop is at the tenth, the fifty after it find nothing to drop
        for _ in 0..60 {
            q.idle().await;
            q.state.reconcile().await;
        }
        assert!(q.state.containers.is_empty(), "round {round}");
        q.with(|e| e.list_fails = false);
        q.state.reconcile().await;
        assert_eq!(q.state.containers.len(), 3);
    }
    let text = log.text();
    let warns = text
        .matches("the engine's container list has failed")
        .count();
    println!(
        "ECONT9QA WARNS {warns} DROPPED_FIELD {}",
        text.contains("dropped=3")
    );
}

/// The WARN rate of the stale drop: 60 failed lists in a row, twice (a good list between), warn twice in all, not 120 times, and the
/// line says how many entries went (`dropped=3`). Run in a process of its own: the call site is process-wide state and a capture
/// beside other tests loses lines (see `econt9qa_a_call_site_first_reached_by_a_thread_without_a_subscriber_is_lost_to_a_capture`).
#[test]
fn econt9qa_the_drop_warns_once_per_drop() {
    let exe = std::env::current_exe().expect("this test binary");
    let out = std::process::Command::new(exe)
        .args([
            "--exact",
            "metrics::streamweb::econt5_socket_tests::econt9_qa::econt9qa_child_the_drop_warns_once",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("ECONT9QA_WARN_CHILD", "1")
        .output()
        .expect("the child runs");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{text}");
    assert!(
        text.contains("ECONT9QA WARNS 2 DROPPED_FIELD true"),
        "two drops, two warnings: {text}"
    );
}

/// E-CONT-10 (the fixes for the findings of this QA) runs on the engine and the rig above.
#[path = "streamweb_econt10_sock_tests.rs"]
mod econt10;

/// The QA of E-CONT-10 (run8-agent-econt10-qa) on the same engine and rig.
#[path = "streamweb_econt10_qa_sock_tests.rs"]
mod econt10_qa;
