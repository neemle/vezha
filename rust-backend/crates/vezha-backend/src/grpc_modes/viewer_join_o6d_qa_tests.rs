//! VEZHA-36 O6d QA and TL review: the identity compare of the stop debounce timer (F-2 of the O6c QA), attacked with
//! instruments that are not the author's.
//!
//! 1. **A model with a stuck agent.** The author's four tests pin single paths of ONE feature. The harm of F-2 is the
//!    composition: an old timer in its push (the agent's channel is full), joins that cancel nothing the timer still
//!    watches, joins dropped in their own push, leaves that register newer debounces. Seeded random sequences of those
//!    operations on a paused clock against a channel that holds ONE message, with two features, check after EVERY step
//!    that (I0) the hub's count is the model's plus the joins in flight, (I1) an entry in the map means a count of zero
//!    (a join removes it), (I3) a debounce registered less than 4 s ago, for a count that is still zero, is in the map
//!    whatever an older timer is doing (this is the property an older timer that removes by key alone violates), and at
//!    the end of every sequence (I2) the map is empty after the clock has run out and the agent has read everything,
//!    and the last configuration the agent was told is the one the counts ask for (no collector left on, none off under
//!    a viewer).
//! 2. **Three debounces of one key** (one per join and leave cycle) with the oldest timer mid-push: neither of the two
//!    older timers may remove the entry of the newest.
//! 3. **No growth.** Many cycles over many servers and features: the map is empty again, and no timer task is left.
//! 4. **The order of the tick's two messages** (F-1, the adjacency rule of `config_lists`): with room in the channel
//!    the config push of a tick and its `PolicyUpdate` are never parted by a viewer's push (nothing suspends between
//!    them: a current-thread runtime cannot run another task there); with a FULL channel and the connection lock held
//!    (the one place where the tick suspends between its two statements) the viewer's push queues BEHIND the tick's
//!    `PolicyUpdate`, because both wait for the same lock in the order they came: so on the current-thread runtime of
//!    the streaming tier the adjacency rule has no reachable blind spot, whatever the state of the agent's channel.
//!
//! No assertion is a duration; every sequence names its seed.

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use vezha_application::{OnDemandFeature, TelemetryViewers};

use super::*;

type Inbox = mpsc::Receiver<Result<grpc::ServerToAgent, Status>>;

async fn poll_once<F: Future + Unpin>(future: &mut F) -> Poll<F::Output> {
    poll_fn(|cx| Poll::Ready(Pin::new(&mut *future).poll(cx))).await
}

async fn settle() {
    for _ in 0..40 {
        tokio::task::yield_now().await;
    }
}

fn count_in(hub: &AgentHub, server: Uuid, feature: &'static str) -> u32 {
    let map = hub
        .viewer_counts
        .try_read()
        .expect("nobody holds the viewer map");
    map.get(&server).map_or(0, |counts| {
        counter_of(counts, feature)
            .expect("a feature of the closed set")
            .load(Ordering::Relaxed)
    })
}

fn has_debounce(hub: &AgentHub, server: Uuid, feature: &'static str) -> bool {
    hub.stop_debounce
        .try_read()
        .expect("nobody holds the debounce map")
        .contains_key(&(server, feature))
}

fn collectors(message: &grpc::ServerToAgent) -> Option<Vec<i32>> {
    match &message.payload {
        Some(grpc::server_to_agent::Payload::ConfigUpdate(update)) => update
            .metric_config
            .as_ref()
            .map(|config| config.active_collectors.clone()),
        _ => None,
    }
}

fn holds(list: &[i32], feature: OnDemandFeature) -> bool {
    let wanted = match feature {
        OnDemandFeature::Processes => grpc::CollectionFeature::Processes,
        OnDemandFeature::Containers => grpc::CollectionFeature::Containers,
        OnDemandFeature::Services => grpc::CollectionFeature::Services,
        OnDemandFeature::WebStats => grpc::CollectionFeature::WebStats,
    };
    list.contains(&(wanted as i32))
}

/// xorshift64*: the sequences are the same on every run, a failure names its seed.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 11) % n
    }
}

// ----------------------------------------------------------------------
// 1. the model with a stuck agent
// ----------------------------------------------------------------------

const FEATURES: [OnDemandFeature; 2] = [OnDemandFeature::Processes, OnDemandFeature::Containers];

fn name_of(index: usize) -> &'static str {
    FEATURES[index].as_str()
}

type JoinInFlight = Pin<Box<dyn Future<Output = u32>>>;

struct World {
    hub: Arc<AgentHub>,
    directory: Arc<LocalAgentDirectory>,
    server: Uuid,
    inbox: Inbox,
    /// the joins that wait for room in their push: (feature index, the future)
    in_flight: Vec<(usize, JoinInFlight)>,
    /// the completed joins less the leaves
    held: [u32; 2],
    /// when the last debounce of the feature was registered (virtual time), cleared by a join
    registered: [Option<tokio::time::Instant>; 2],
    /// what the agent was last told, per feature
    told: [bool; 2],
    log: Vec<String>,
}

impl World {
    async fn new() -> (World, StreamRegistration) {
        let hub = AgentHub::new();
        // the paused clock runs only as far as the sequence moves it, an hour is never reached
        hub.set_agent_send_timeout(Duration::from_secs(3600));
        let directory = Arc::new(LocalAgentDirectory::new(hub.clone()));
        let server = Uuid::new_v4();
        let (tx, inbox) = mpsc::channel::<Result<grpc::ServerToAgent, Status>>(1);
        let registration = hub.register(server, tx).await;
        let world = World {
            hub,
            directory,
            server,
            inbox,
            in_flight: Vec::new(),
            held: [0; 2],
            registered: [None; 2],
            told: [false; 2],
            log: Vec::new(),
        };
        (world, registration)
    }

    fn in_flight_of(&self, feature: usize) -> u32 {
        self.in_flight.iter().filter(|(f, _)| *f == feature).count() as u32
    }

    /// One message off the agent's channel, if there is one.
    fn read_one(&mut self) {
        if let Ok(message) = self.inbox.try_recv()
            && let Some(list) = collectors(&message.expect("no error frame"))
        {
            for (index, feature) in FEATURES.iter().enumerate() {
                self.told[index] = holds(&list, *feature);
            }
        }
    }

    /// `times` reads of one message, each followed by a settle.
    async fn read_many(&mut self, times: usize) {
        for _ in 0..times {
            self.read_one();
            settle().await;
        }
    }

    /// The joins in flight that have room now complete.
    async fn poll_in_flight(&mut self) {
        let mut waiting = Vec::new();
        for (feature, mut join) in std::mem::take(&mut self.in_flight) {
            match poll_once(&mut join).await {
                Poll::Ready(_) => {
                    self.held[feature] += 1;
                    self.registered[feature] = None;
                }
                Poll::Pending => waiting.push((feature, join)),
            }
        }
        self.in_flight = waiting;
    }

    async fn join(&mut self, feature: usize) {
        let directory = self.directory.clone();
        let server = self.server;
        let mut join: JoinInFlight =
            Box::pin(async move { directory.viewer_joined(server, FEATURES[feature]).await });
        // the join has taken its count and removed the entry of the feature as soon as it is polled
        // (the lock is free): from here no debounce of the feature is registered
        self.registered[feature] = None;
        match poll_once(&mut join).await {
            Poll::Ready(_) => self.held[feature] += 1,
            Poll::Pending => self.in_flight.push((feature, join)),
        }
    }

    async fn leave(&mut self, feature: usize) {
        let reaches_zero = self.held[feature] == 1 && self.in_flight_of(feature) == 0;
        self.directory
            .viewer_left(self.server, FEATURES[feature])
            .await;
        self.held[feature] -= 1;
        if reaches_zero {
            self.registered[feature] = Some(tokio::time::Instant::now());
        }
    }

    /// A join in flight is dropped (the client left): the guard gives the count back, and registers the debounce at the
    /// drop when that makes the count zero.
    fn drop_in_flight(&mut self, pick: usize) {
        let (feature, join) = self.in_flight.remove(pick);
        drop(join);
        let name = name_of(feature);
        if count_in(&self.hub, self.server, name) == 0 {
            self.registered[feature] = Some(tokio::time::Instant::now());
        }
    }

    /// I0, I1 and I3 of one feature (see the head of the file).
    fn check_feature(&self, feature: usize, what: &str) {
        let name = name_of(feature);
        let count = count_in(&self.hub, self.server, name);
        let log = &self.log;
        let expected = self.held[feature] + self.in_flight_of(feature);
        assert_eq!(count, expected, "I0 {name} after {what}: {log:?}");
        let entry = has_debounce(&self.hub, self.server, name);
        if entry {
            assert_eq!(
                count, 0,
                "I1 {name}: an entry under a viewer after {what}: {log:?}"
            );
        }
        if let Some(at) = self.registered[feature]
            && count == 0
            && tokio::time::Instant::now().duration_since(at) < Duration::from_secs(4)
        {
            assert!(
                entry,
                "I3 {name}: a young debounce is not in the map after {what}: {log:?}"
            );
        }
    }

    async fn check(&mut self, what: &str) {
        settle().await;
        for feature in 0..2 {
            self.check_feature(feature, what);
        }
    }

    /// The agent reads everything, the clock runs out, until the hub is quiet.
    async fn flush(&mut self) {
        for _ in 0..60 {
            for _ in 0..4 {
                self.read_one();
                settle().await;
                self.poll_in_flight().await;
            }
            tokio::time::advance(Duration::from_secs(6)).await;
            settle().await;
        }
        for _ in 0..8 {
            self.read_one();
            settle().await;
            self.poll_in_flight().await;
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Join(usize),
    Leave(usize),
    Drop(usize),
    Read,
    Advance(u64),
    Skip,
}

impl World {
    fn pick(&self, rng: &mut Rng) -> Op {
        let feature = rng.below(2) as usize;
        match rng.below(100) {
            0..25 => Op::Join(feature),
            25..45 if self.held[feature] > 0 => Op::Leave(feature),
            45..55 if !self.in_flight.is_empty() => {
                Op::Drop(rng.below(self.in_flight.len() as u64) as usize)
            }
            55..70 => Op::Read,
            70..100 => Op::Advance(1 + rng.below(7)),
            _ => Op::Skip,
        }
    }

    async fn run(&mut self, op: Op) -> String {
        match op {
            Op::Join(feature) => {
                self.join(feature).await;
                format!("join {}", name_of(feature))
            }
            Op::Leave(feature) => {
                self.leave(feature).await;
                format!("leave {}", name_of(feature))
            }
            Op::Drop(pick) => {
                let name = name_of(self.in_flight[pick].0);
                self.drop_in_flight(pick);
                format!("drop a join in flight of {name}")
            }
            Op::Read => {
                self.read_one();
                settle().await;
                self.poll_in_flight().await;
                "the agent reads one".to_string()
            }
            Op::Advance(seconds) => {
                tokio::time::advance(Duration::from_secs(seconds)).await;
                format!("advance {seconds} s")
            }
            Op::Skip => "skipped".to_string(),
        }
    }

    /// I2 of one feature: the map is empty, no viewer is held, the agent was left collecting nothing.
    fn check_quiet(&self, feature: usize, seed: u64) {
        let name = name_of(feature);
        let log = &self.log;
        assert!(
            !has_debounce(&self.hub, self.server, name),
            "I2 {name}: map not empty, seed {seed}: {log:?}"
        );
        assert_eq!(count_in(&self.hub, self.server, name), 0, "seed {seed}");
        assert!(
            !self.told[feature],
            "I2 {name}: the agent keeps collecting it, seed {seed}: {log:?}"
        );
    }

    /// The clients go (every join in flight is dropped, every viewer leaves), the clock runs out: I2.
    async fn end_and_check(&mut self, seed: u64) {
        while !self.in_flight.is_empty() {
            self.drop_in_flight(0);
        }
        for feature in 0..2 {
            while self.held[feature] > 0 {
                self.leave(feature).await;
            }
        }
        self.log.push("everybody left".to_string());
        self.flush().await;
        for feature in 0..2 {
            self.check_quiet(feature, seed);
        }
    }
}

async fn run_sequence(seed: u64, steps: usize) {
    let (mut world, _registration) = World::new().await;
    let mut rng = Rng::new(seed);
    for step in 0..steps {
        let op = world.pick(&mut rng);
        let what = world.run(op).await;
        world.log.push(format!("{step}:{what}"));
        world
            .check(&format!("step {step} ({what}), seed {seed}"))
            .await;
    }
    world.end_and_check(seed).await;
}

#[tokio::test(start_paused = true)]
async fn the_map_and_the_count_follow_a_model_with_a_stuck_agent() {
    for seed in 1..=300 {
        run_sequence(seed, 50).await;
    }
}

// ----------------------------------------------------------------------
// 2. three debounces of one key, the oldest mid-push
// ----------------------------------------------------------------------

/// D1 mid-push (the channel is full); a viewer joins and leaves (D2), joins and leaves again (D3). When the agent
/// reads, the push of D1 goes in and D1 ends: D2 (cancelled by the second join, it pushes nothing) and D3 must keep
/// their meaning: the entry is D3's until D3's own timer ends, 5 s after its registration, and the map is empty after.
#[tokio::test(start_paused = true)]
async fn the_oldest_of_three_timers_leaves_the_entry_of_the_newest() {
    let (mut world, _registration) = World::new().await;
    d1_is_mid_push(&mut world).await;
    d2_and_d3_are_registered_by_dropped_joins(&world).await;
    // the agent reads: D1's push goes in, D1's timer ends
    world.read_many(6).await;
    let server = world.server;
    assert!(
        has_debounce(&world.hub, server, "processes"),
        "an older timer removed the entry of the newest debounce"
    );
    // the newest fires 5 s after its registration and leaves the map empty
    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(2)).await;
        settle().await;
        world.read_many(1).await;
    }
    world.read_many(4).await;
    assert!(!has_debounce(&world.hub, server, "processes"));
}

/// D1: a viewer joins and leaves; a viewer of the OTHER feature fills the channel with its start push, so D1's stop
/// push waits for room, with its entry in the map.
async fn d1_is_mid_push(world: &mut World) {
    world.join(0).await;
    world.read_one();
    world.leave(0).await;
    settle().await;
    world.join(1).await;
    tokio::time::advance(Duration::from_secs(6)).await;
    settle().await;
    assert!(has_debounce(&world.hub, world.server, "processes"));
}

/// D2 and D3 while D1 waits: each join removes the entry and is dropped in its own push, which registers a newer one.
async fn d2_and_d3_are_registered_by_dropped_joins(world: &World) {
    for _ in 0..2 {
        let joined = world
            .directory
            .viewer_joined(world.server, OnDemandFeature::Processes);
        let mut again = Box::pin(joined);
        assert!(
            poll_once(&mut again).await.is_pending(),
            "the join waits for room"
        );
        drop(again);
        settle().await;
        assert_eq!(count_in(&world.hub, world.server, "processes"), 0);
        assert!(has_debounce(&world.hub, world.server, "processes"));
    }
}

// ----------------------------------------------------------------------
// 3. no growth
// ----------------------------------------------------------------------

fn alive_tasks() -> usize {
    tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks()
}

/// Twelve servers, each with an agent whose channel is big enough never to fill.
async fn twelve_servers(hub: &Arc<AgentHub>) -> (Vec<Uuid>, Vec<Inbox>, Vec<StreamRegistration>) {
    let servers: Vec<Uuid> = (0..12).map(|_| Uuid::new_v4()).collect();
    let (mut inboxes, mut registrations) = (Vec::new(), Vec::new());
    for server in &servers {
        let (tx, inbox) = mpsc::channel::<Result<grpc::ServerToAgent, Status>>(4096);
        registrations.push(hub.register(*server, tx).await);
        inboxes.push(inbox);
    }
    (servers, inboxes, registrations)
}

/// One viewer joins and leaves, or two do (a join of a second viewer, then both leave).
async fn one_cycle(directory: &LocalAgentDirectory, rng: &mut Rng, servers: &[Uuid]) {
    let server = servers[rng.below(12) as usize];
    let feature = FEATURES[rng.below(2) as usize];
    directory.viewer_joined(server, feature).await;
    if rng.below(4) == 0 {
        directory.viewer_joined(server, feature).await;
        directory.viewer_left(server, feature).await;
    }
    directory.viewer_left(server, feature).await;
}

#[tokio::test(start_paused = true)]
async fn many_cycles_over_many_keys_leave_an_empty_map_and_no_timer_task() {
    let hub = AgentHub::new();
    let directory = LocalAgentDirectory::new(hub.clone());
    let (servers, mut inboxes, _registrations) = twelve_servers(&hub).await;
    settle().await;
    let baseline = alive_tasks();
    let mut rng = Rng::new(7);
    for cycle in 0..3000u64 {
        one_cycle(&directory, &mut rng, &servers).await;
        if cycle % 50 == 0 {
            tokio::time::advance(Duration::from_secs(1)).await;
            settle().await;
        }
    }
    // the clock runs out and every timer ends
    for _ in 0..4 {
        tokio::time::advance(Duration::from_secs(6)).await;
        settle().await;
    }
    let pending = hub.pending_stop_debounces().await;
    let alive = alive_tasks();
    assert_eq!(pending, 0, "the map did not shrink");
    assert!(
        alive <= baseline,
        "{alive} tasks alive, {baseline} before: a timer task is left"
    );
    inboxes
        .iter_mut()
        .for_each(|inbox| while inbox.try_recv().is_ok() {});
}

// ----------------------------------------------------------------------
// 4. the order of the tick's two messages
// ----------------------------------------------------------------------

/// What the agent was told, in order: a config list (does it hold processes?) or a policy update.
#[derive(Clone, Debug, PartialEq)]
enum Told {
    Config { processes: bool },
    Policy,
}

fn told_of(message: &grpc::ServerToAgent) -> Option<Told> {
    match &message.payload {
        Some(grpc::server_to_agent::Payload::PolicyUpdate(_)) => Some(Told::Policy),
        _ => collectors(message).map(|list| Told::Config {
            processes: holds(&list, OnDemandFeature::Processes),
        }),
    }
}

fn drain_told(inbox: &mut Inbox) -> Vec<Told> {
    std::iter::from_fn(|| inbox.try_recv().ok())
        .filter_map(|message| told_of(&message.expect("no error frame")))
        .collect()
}

/// The two statements of the end of a tick of the policy loop (`policy.rs`: the config push, then the `PolicyUpdate`).
async fn the_end_of_a_tick(
    hub: &AgentHub,
    server: Uuid,
    registration: &StreamRegistration,
    tx: &AgentTx,
) {
    hub.push_collection_config(server).await;
    let msg = grpc::ServerToAgent {
        payload: Some(grpc::server_to_agent::Payload::PolicyUpdate(
            grpc::PolicyUpdate::default(),
        )),
    };
    let cancel = tokio_util::sync::CancellationToken::new();
    policy::send_policy_update(hub, server, registration.generation, tx, &cancel, msg).await;
}

/// The agent reads whatever comes, over four settles.
async fn read_for_a_while(inbox: &mut Inbox) -> Vec<Told> {
    let mut told = Vec::new();
    for _ in 0..4 {
        settle().await;
        told.extend(drain_told(inbox));
    }
    told
}

fn config(processes: bool) -> Told {
    Told::Config { processes }
}

/// Is there a list WITHOUT processes, then one WITH it, then the `PolicyUpdate`: a viewer's push between a tick's
/// config and its `PolicyUpdate`, the one order the adjacency rule of `config_lists` gets wrong?
fn a_viewer_parted_a_tick(told: &[Told]) -> bool {
    told.windows(3).any(|w| {
        matches!(
            w,
            [
                Told::Config { processes: false },
                Told::Config { processes: true },
                Told::Policy
            ]
        )
    })
}

async fn yields(times: usize) {
    for _ in 0..times {
        tokio::task::yield_now().await;
    }
}

/// One round on one task, with room in the channel: the end of a tick after `tick_yields` yields and a viewer's join
/// after `join_yields`; what the agent was told.
async fn one_round(tick_yields: usize, join_yields: usize) -> Vec<Told> {
    let hub = AgentHub::new();
    let directory = LocalAgentDirectory::new(hub.clone());
    let server = Uuid::new_v4();
    let (tx, mut inbox) = mpsc::channel::<Result<grpc::ServerToAgent, Status>>(64);
    let registration = hub.register(server, tx.clone()).await;
    let tick = async {
        yields(tick_yields).await;
        the_end_of_a_tick(&hub, server, &registration, &tx).await;
    };
    let viewer = async {
        yields(join_yields).await;
        let feature = OnDemandFeature::Processes;
        directory.viewer_joined(server, feature).await;
    };
    tokio::join!(tick, viewer);
    drain_told(&mut inbox)
}

/// With room in the channel (a reading agent) nothing suspends between the tick's config push and its `PolicyUpdate`
/// (`try_send` is synchronous, the select over the cancel token is ready on its first poll), so on the current-thread
/// runtime of the streaming tier no viewer's push can land between them, however the tasks are interleaved.
#[tokio::test]
async fn with_room_in_the_channel_no_viewer_push_parts_a_tick_from_its_policy_update() {
    for join_yields in 0..12 {
        for tick_yields in 0..12 {
            let told = one_round(tick_yields, join_yields).await;
            let at = format!("({tick_yields}, {join_yields}): {told:?}");
            assert!(
                !a_viewer_parted_a_tick(&told),
                "a viewer's push parted a tick {at}"
            );
            assert!(told.contains(&Told::Policy), "{at}");
        }
    }
}

/// A hub, a registered agent whose channel holds ONE message and is full (the first viewer's config, of containers,
/// took the slot).
struct FullChannel {
    hub: Arc<AgentHub>,
    directory: Arc<LocalAgentDirectory>,
    server: Uuid,
    inbox: Inbox,
    tx: AgentTx,
    registration: Arc<StreamRegistration>,
}

async fn a_full_channel() -> FullChannel {
    let hub = AgentHub::new();
    hub.set_agent_send_timeout(Duration::from_secs(3600));
    let directory = Arc::new(LocalAgentDirectory::new(hub.clone()));
    let server = Uuid::new_v4();
    let (tx, inbox) = mpsc::channel::<Result<grpc::ServerToAgent, Status>>(1);
    let registration = Arc::new(hub.register(server, tx.clone()).await);
    let containers = OnDemandFeature::Containers;
    directory.viewer_joined(server, containers).await;
    FullChannel {
        hub,
        directory,
        server,
        inbox,
        tx,
        registration,
    }
}

impl FullChannel {
    fn start_the_end_of_a_tick(&self) -> tokio::task::JoinHandle<()> {
        let (hub, tx, registration) =
            (self.hub.clone(), self.tx.clone(), self.registration.clone());
        let server = self.server;
        tokio::spawn(async move { the_end_of_a_tick(&hub, server, &registration, &tx).await })
    }

    fn start_a_viewer(&self) -> tokio::task::JoinHandle<u32> {
        let (directory, server) = (self.directory.clone(), self.server);
        tokio::spawn(async move {
            directory
                .viewer_joined(server, OnDemandFeature::Processes)
                .await
        })
    }
}

/// The one place where the tick suspends between its two statements, with its viewer. The agent does not read: the
/// tick's config waits for room, takes the slot when the agent reads, and the `PolicyUpdate` finds the channel full
/// again and goes for the connection lock (somebody holds it: the registration of a new stream takes it for writing),
/// before it is queued for room. A viewer that joins now needs the same lock for its push, behind the tick's request:
/// when the lock is released the tick is served first, so the agent is told the first config, the tick's config, the
/// `PolicyUpdate` and only then the viewer's config. The adjacency rule of `config_lists` has no blind spot here: the
/// viewer's push does not land between the tick's two messages (it does on a multi-thread runtime, where its
/// `try_send` can run on another thread in the microseconds between the tick's two `try_send`s; the streaming tier
/// has none).
#[tokio::test(start_paused = true)]
async fn a_full_channel_and_a_held_connection_lock_queue_a_viewer_behind_the_ticks_policy_update() {
    let mut rig = a_full_channel().await;
    let tick = rig.start_the_end_of_a_tick();
    settle().await;
    // the lock is taken while the tick waits for room (nobody holds it at this instant); the agent reads the first
    // config, the tick's config takes the slot and its PolicyUpdate waits for the lock before it is queued for room
    let held = rig.hub.connections.write().await;
    let mut told = drain_told(&mut rig.inbox);
    settle().await;
    told.extend(drain_told(&mut rig.inbox));
    assert_eq!(
        told,
        vec![config(false), config(false)],
        "the PolicyUpdate waits for the lock"
    );
    // a viewer joins: its push needs the lock too, behind the tick's request
    let viewer = rig.start_a_viewer();
    settle().await;
    assert!(
        drain_told(&mut rig.inbox).is_empty(),
        "nothing moves while the lock is held"
    );
    drop(held);
    told.extend(read_for_a_while(&mut rig.inbox).await);
    assert_eq!(viewer.await.expect("the join ends"), 1);
    tick.await.expect("the tick ends");
    told.extend(drain_told(&mut rig.inbox));
    let expected = vec![config(false), config(false), Told::Policy, config(true)];
    assert_eq!(
        told, expected,
        "the viewer's push must queue behind the tick's policy update"
    );
}
