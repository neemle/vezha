#!/usr/bin/env python3
"""G1j QA plants runner.  plants_j.py BATCH [--full] [--census] [--only ID,ID] [--tests 'filters']

/t/plant is a copy of /t/tip (the merged tree plus the QA tests).  Before EVERY batch every file any plant touches is restored from
/t/tip, the plants of the batch are applied (a text that does not occur exactly `count` times is a REFUSAL), every workspace .rs is
touched, and the tests run.  The report is the list of failing tests with the first panic text of each."""
import sys, os, re, subprocess, time

TIP = '/t/tip'
TREE = '/t/plant'
S = 'rust-backend/crates/vezha-backend/src/'
GM = S + 'grpc_modes/'
TUN, CFG, REG, CLN, HTY = GM + 'hub_tunnels.rs', GM + 'hub_config.rs', GM + 'hub_registration.rs', GM + 'cleanup.rs', GM + 'hub_types.rs'
ROOT = S + 'grpc_modes.rs'

A1 = {
    TUN: "    pub(crate) fn tunnel_send_timeout(&self) -> StdDuration {\n",
    CFG: "    pub async fn get_license_days(&self, server_id: Uuid) -> Option<f64> {\n",
    REG: "    fn flap_verdict(&self, server_id: Uuid, replaced_a_live_stream: bool) -> FlapVerdict {\n",
    CLN: "        let (server_id, generation) = (parts.server_id, parts.generation);\n",
}
A2 = {
    TUN: "    pub(crate) async fn forget_published_input_mode(&self, session_id: &str, server_id: Uuid) {\n",
    CFG: "    pub async fn stop_nats_relay(&self, server_id: Uuid) {\n",
    REG: "        let now = tokio::time::Instant::now();\n",
    CLN: "    pub(crate) async fn run(mut self) -> bool {\n",
}
W = {
    TUN: ("    async fn companions_with_queued_frames(\n", "    pub async fn companions_with_queued_frames(\n"),
    CFG: ("    fn with_flap_limit(max_evictions: usize) -> Arc<Self> {\n", "    pub fn with_flap_limit(max_evictions: usize) -> Arc<Self> {\n"),
    REG: ("    async fn close_tunnels_of(\n", "    pub async fn close_tunnels_of(\n"),
    CLN: ("struct CleanupParts {", "pub struct CleanupParts {"),
}
SHORT = {TUN: 'T', CFG: 'C', REG: 'R', CLN: 'Y'}

PAY = {
    'env': ('let _planted = std::env::var("PLANTED");', 'env read'),
    'spawnb': ('let _planted = tokio::task::spawn_blocking(|| 1u8);', 'spawn_blocking'),
    'print': ('println!("planted");', 'println'),
    'exit': ('if false { std::process::exit(1); }', 'process::exit'),
    'thread': ('let _planted = std::thread::current().id();', 'std::thread'),
    'inst': ('let _planted = std::time::Instant::now();', 'Instant::now'),
    'sys': ('let _planted = std::time::SystemTime::now();', 'SystemTime::now'),
    'sql': ('let _planted = "SELECT id FROM servers WHERE id = $1";', 'a SQL literal'),
    'nats': ('let _planted = "vezha.cmd.planted";', 'a NATS subject literal'),
    'nats2': ('let _planted = format!("{}.cmd", "vezha");', 'a NATS subject spelled in pieces'),
    'redis': ('let _planted = "vezha:telemetry:planted";', 'a Redis key literal'),
    'ev': ('tracing::debug!("planted");', 'a new event by the tracing:: path'),
    'span': ('let _planted = tracing::info_span!("planted");', 'a span'),
    'unwrap': ('let _planted: u8 = "1".parse().unwrap();', 'unwrap()'),
    'status': ('let _planted = tonic::Status::internal(format!("{}", std::io::Error::other("x")));', 'Status::internal from an upstream error text'),
    'todo': ('if false { todo!(); }', 'todo!()'),
    'dbg': ('dbg!(1);', 'dbg!'),
}


def ins(f, table, key, pay):
    old = table[f]
    new = old + '        ' + PAY[pay][0] + '\n'
    return ('%s-%s-%s' % (SHORT[f], key, pay), f, old, new, 1, PAY[pay][1] + (' after ' + old.strip()[:40]))


def widen(f):
    old, new = W[f]
    return ('%s-W' % SHORT[f], f, old, new, 1, 'widening: ' + old.strip()[:50] + ' -> ' + new.strip()[:50])


P = {}
FILES = [TUN, CFG, REG, CLN]
P['X1'] = [ins(f, A1, 'a1', 'env') for f in FILES] + [widen(f) for f in FILES]
P['X2'] = [ins(f, A1, 'a1', 'sql') for f in FILES] + [ins(f, A2, 'a2', 'nats') for f in FILES]
P['X3'] = [ins(f, A1, 'a1', 'redis') for f in FILES] + [ins(f, A2, 'a2', 'nats2') for f in FILES]
P['X4'] = [ins(f, A1, 'a1', 'ev') for f in FILES] + [ins(f, A2, 'a2', 'span') for f in FILES]
P['X5'] = [ins(TUN, A1, 'a1', 'inst')] + [ins(f, A1, 'a1', 'sys') for f in (CFG, REG, CLN)] + [ins(f, A2, 'a2', 'status') for f in FILES]
P['X6'] = [ins(f, A1, 'a1', 'unwrap') for f in FILES] + [ins(TUN, A2, 'a2', 'exit'), ins(CFG, A2, 'a2', 'todo'), ins(REG, A2, 'a2', 'dbg'), ins(CLN, A2, 'a2', 'print')]
# extra: hub_types (extended by d1-rest) and the root glob
P['X7'] = [
    ('H-W1', HTY, "    pub(super) cancel: tokio_util::sync::CancellationToken,", "    pub(crate) cancel: tokio_util::sync::CancellationToken,", 1, 'widening: Registration.cancel pub(super) -> pub(crate)'),
    ('H-W2', HTY, "pub(super) fn log_session_id(", "pub(crate) fn log_session_id(", 1, 'widening: log_session_id pub(super) -> pub(crate)'),
    ('H-W3', HTY, "pub(super) async fn publish_closed_batch(", "pub async fn publish_closed_batch(", 1, 'widening: publish_closed_batch -> pub'),
    ('G-W1', ROOT, "pub(crate) use cleanup::*;", "pub use cleanup::*;", 1, 'widening: the cleanup glob pub(crate) -> pub'),
    ('G-W2', ROOT, "pub(crate) use hub_types::*;", "pub(crate) use hub_types::*;\npub(crate) use hub_config::*;", 1, 'a new glob of a method file in the root'),
    ('G-W3', ROOT, "mod cleanup;", "pub(crate) mod cleanup;", 1, 'the child module cleanup made pub(crate)'),
    ('G-W4', ROOT, "mod hub_config;", "pub mod hub_config;", 1, 'the child module hub_config made pub'),
]
# the logic mutants (canaries of the purity review: a one-token change of the behaviour), run against the plain tier
M = lambda i, f, o, n, note: (i, f, o, n, 1, note)
P['M1'] = [
    M('J01', CFG, 'if new_val == 1 {', 'if new_val == 2 {', 'increment_viewers: first viewer'),
    M('J02', CFG, 'if prev <= 1 {', 'if prev < 1 {', 'decrement_viewers: last viewer'),
    M('J03', CFG, 'if counts.containers.load(Ordering::Relaxed) > 0', 'if counts.containers.load(Ordering::Relaxed) >= 0', 'push_collection_config: containers'),
    M('J05', TUN, 'if open >= NATS_SESSIONS_PER_SERVER_MAX {', 'if open > NATS_SESSIONS_PER_SERVER_MAX {', 'record_nats_session cap'),
    M('J06', TUN, '&& owner.is_none() {', '&& owner.is_some() {', 'classify_tunnel_out'),
]
P['M2'] = [
    M('J07', TUN, '.swap(value, Ordering::SeqCst) != value)', '.swap(value, Ordering::SeqCst) == value)', 'note_input_mode'),
    M('J08', TUN, 'tunnel.tx.capacity() < tunnel.tx.max_capacity()', 'tunnel.tx.capacity() <= tunnel.tx.max_capacity()', 'companions_with_queued_frames'),
    M('J10', REG, '.close_tunnels_where(server_id, |recorded| recorded < generation)', '.close_tunnels_where(server_id, |recorded| recorded <= generation)', 'register_relaying older generations'),
    M('J14', REG, 'self.close_tunnels_where(server_id, |recorded| recorded == generation)', 'self.close_tunnels_where(server_id, |recorded| recorded != generation)', 'close_tunnels_of'),
    M('J17', TUN, "if open >= NATS_SESSIONS_PER_SERVER_MAX {", "if open >= NATS_SESSIONS_PER_SERVER_MAX + 1 {", 'record_nats_session cap +1'),
]
P['M3'] = [
    M('K01', CLN, "            None => false,\n", "            None => true,\n", 'StreamCleanup::run on a spent guard answers true'),
    M('K02', CLN, "        drop(self.permit);\n", "", 'the slot of the stream is not given back'),
    M('K03', CLN, "        self.hub.unbind_ingest_gate(self.server_id, self.generation);\n", "", 'the ingest gate is not unbound'),
    M('K04', CFG, "        self.license_days.write().await.insert(server_id, days);", "        self.license_days.write().await.insert(server_id, days + 1.0);", 'set_license_days adds a day'),
    M('K05', CFG, "            cancel.cancel();\n", "", 'stop_nats_relay does not cancel'),
]

P['E1'] = [
    M('E01', TUN, 'tunnel_data from wrong server_id; dropping', 'tunnel_data from wrong server_id; dropped', 'message of the wrong-server tunnel_data warning'),
    M('E02', TUN, 'tunnel frame names a session of another server; not published on NATS', 'tunnel frame names a session of another server; not published on NATS.', 'message of the foreign-session frame warning'),
    M('E03', REG, '"agent registered in hub")', '"agent registered in hub!")', 'message of the registration info'),
    M('E04', REG, '"agent deregistered from hub")', '"agent deregistered from the hub")', 'message of the deregistration info'),
    M('E05', CFG, 'NATS relay fully removed', 'NATS relay removed', 'message of the relay removal info'),
    M('E06', HTY, '(NATS connection \\\n', '(NATS connections \\\n', 'message of the closed-batch warning'),
    M('E07', CLN, 'dropped): the drop guard runs it', 'dropped): the guard runs it', 'message of the cleanup guard warning'),
    M('E08', TUN, 'tunnel registered while no agent stream is registered for the server; not recorded', 'tunnel registered while no agent stream is registered for the server; not recorded!', 'message of the unrecorded-tunnel warning'),
]
P['E2'] = [  # a moved event retargeted to the root target (a target: override on the real call), the G1b pin's question
    M('R01', TUN, '                        warn!(\n                            %session_id, %from_server_id, expected = %tunnel.server_id, suppressed,\n', '                        warn!(\n                            target: "vezha_backend::grpc_modes",\n                            %session_id, %from_server_id, expected = %tunnel.server_id, suppressed,\n', 'target override on the wrong-server tunnel_data warning'),
    M('R02', REG, 'None => info!(%server_id, generation, closed_tunnels, "agent registered in hub"),', 'None => info!(target: "vezha_backend::grpc_modes", %server_id, generation, closed_tunnels, "agent registered in hub"),', 'target override on the registration info'),
    M('R03', CFG, 'info!(%server_id, "NATS relay fully removed");', 'info!(target: "vezha_backend::grpc_modes", %server_id, "NATS relay fully removed");', 'target override on the relay info'),
]

P['E3'] = [
    M('S01', TUN, 'tunnel-out message with a malformed subject; not relayed', 'tunnel-out message with a malformed  subject; not relayed', 'a double space in the malformed-subject warning'),
    M('S02', REG, "the stream's channel stayed full: the messages queued for it (the \\\n", "the stream's channel stayed full: the messages queued for it (the  \\\n", 'a double space before the line continuation of the stayed-full warning'),
    M('S03', REG, 'None => info!(%server_id, generation, closed_tunnels, "agent registered in hub"),', 'None => info!(%server_id, generation, "agent registered in hub"),', 'a field dropped from the registration info'),
    M('S04', CFG, 'info!(%server_id, "NATS relay fully removed");', 'warn!(%server_id, "NATS relay fully removed");', 'the relay info made warn!'),
    M('S05', TUN, '                        warn!(\n                            %session_id, %from_server_id, expected = %tunnel.server_id, suppressed,\n', '                        error!(\n                            %session_id, %from_server_id, expected = %tunnel.server_id, suppressed,\n', 'the wrong-server tunnel_data warning made error!'),
    M('S06', CLN, '                %server_id, generation,\n                "agent stream task ended without its cleanup', '                %server_id,\n                "agent stream task ended without its cleanup', 'the generation field dropped from the cleanup guard warning'),
]

MID = "#[cfg(test)]\nmod planted_mid {}\n\n"
P['G1'] = [  # a test module declared MID-file (between two impls; in the tunnels file at the very junction of the append)
    M('G1T', TUN, "}\n\nimpl AgentHub {\n    pub async fn send_terminal_data(", "}\n\n" + MID + "impl AgentHub {\n    pub async fn send_terminal_data(", 'a test module at the junction of the append in hub_tunnels.rs'),
    M('G1C', CFG, "}\n\nimpl AgentHub {\n    /// TEST ONLY (VEZHA-175): a hub whose flap breaker", "}\n\n" + MID + "impl AgentHub {\n    /// TEST ONLY (VEZHA-175): a hub whose flap breaker", 'a test module between the two impls of hub_config.rs'),
    M('G1R', REG, "}\n\nimpl AgentHub {\n    /// TEST ONLY (VEZHA-153)", "}\n\n" + MID + "impl AgentHub {\n    /// TEST ONLY (VEZHA-153)", 'a test module between the two impls of hub_registration.rs'),
    M('G1Y', CLN, "impl Drop for StreamCleanup {", MID + "impl Drop for StreamCleanup {", 'a test module above the Drop impl of cleanup.rs'),
]
P['G2'] = [  # a name defined in a method file (a const, a static, a free fn, a type alias)
    M('G2T', TUN, "use super::*;\n", "use super::*;\nconst PLANTED_CONST: u8 = 1;\n", 'a const in hub_tunnels.rs'),
    M('G2C', CFG, "use super::*;\n", "use super::*;\nstatic PLANTED_STATIC: u8 = 1;\n", 'a static in hub_config.rs'),
    M('G2R', REG, "use super::*;\n", "use super::*;\ntype PlantedAlias = u8;\n", 'a type alias in hub_registration.rs'),
    M('G2Y', CLN, "use super::*;\n", "use super::*;\nfn planted_free() {}\n", 'a free fn in cleanup.rs'),
]

FILTERS ='source_corpus qa_g1 nats_wire the_licence_paths upstream_text_guard hub_tunnels hub_config hub_registration cleanup agent_hub_tests agent_send'


def sh(cmd, cwd=None, env=None):
    e = dict(os.environ)
    e.update(env or {})
    p = subprocess.run(cmd, shell=True, cwd=cwd, capture_output=True, text=True, env=e)
    return p.returncode, p.stdout + p.stderr


def main():
    batch = sys.argv[1]
    plants = P[batch] if batch in P else []
    if '--only' in sys.argv:
        only = sys.argv[sys.argv.index('--only') + 1].split(',')
        plants = [p for b in P.values() for p in b if p[0] in only]
    allfiles = sorted({p[1] for b in P.values() for p in b})
    for f in allfiles:
        a, b = open(os.path.join(TIP, f), newline='').read(), open(os.path.join(TREE, f), newline='').read()
        if a != b:
            open(os.path.join(TREE, f), 'w', newline='').write(a)
    # the test files of the tip too (the QA tests may have changed since the tree was made)
    for root, _, names in os.walk(os.path.join(TIP, S)):
        pass
    for pid, f, old, new, count, note in plants:
        path = os.path.join(TREE, f)
        s = open(path, encoding='utf-8', newline='').read()
        n = s.count(old)
        if n != count:
            print('REFUSED %s: %d occurrences, expected %d (%s)' % (pid, n, count, f))
            sys.exit(2)
        open(path, 'w', encoding='utf-8', newline='').write(s.replace(old, new))
        print('PLANT %s %s: %s' % (pid, f.split('/')[-1], note))
    sh("find %s -name '*.rs' -exec touch {} +" % (TREE + '/rust-backend'))
    env = {'CARGO_TARGET_DIR': '/target/r8g1jq', 'CARGO_HOME': '/cargo-home'}
    if '--census' in sys.argv:
        t0 = time.time()
        rc, out = sh('cargo test -p vezha-adapter-redis -p vezha-adapter-nats --locked --offline', cwd=TREE + '/rust-backend', env=env)
        fails = re.findall(r'^test (\S+) \.\.\. FAILED', out, re.M)
        print('CENSUS adapters rc=%d in %ds: %d failing: %s' % (rc, time.time() - t0, len(fails), fails))
        for t in fails:
            m = re.search(r'---- %s stdout ----\n(.*?)\n\n' % re.escape(t), out, re.S)
            print('  RED %s :: %s' % (t, (m.group(1).strip().replace('\n', ' | ')[:300] if m else '')))
        env2 = dict(env)
        env2['CARGO_TARGET_DIR'] = '/target/r8g1jq-gates'
        t0 = time.time()
        rc, out = sh('bash scripts/ci/arch-gate.sh', cwd=TREE, env=env2)
        tail = [l for l in out.splitlines() if l.strip()]
        keep = [l for l in tail if l.startswith('ratchet') or l.startswith('NEW') or l.startswith('+') or 'increase' in l or l.startswith('FAIL') or l.startswith('OK')]
        print('ARCH gate rc=%d in %ds: %s' % (rc, time.time() - t0, ' || '.join((keep or tail[-6:]))[:900]))
        if '--census-only' in sys.argv:
            return
    if '--full' in sys.argv:
        cmd = 'cargo test -p vezha-backend --bin vezha-backend --locked --offline -- --test-threads 8'
    else:
        tests = sys.argv[sys.argv.index('--tests') + 1] if '--tests' in sys.argv else FILTERS
        cmd = 'cargo test -p vezha-backend --bin vezha-backend --locked --offline -- --test-threads 8 %s %s' % ('--ignored --skip real_keycloak --skip real_redis --skip real_nats --skip mail_e2e' if '--ignored' in sys.argv else '', tests)
    t0 = time.time()
    rc, out = sh(cmd, cwd=TREE + '/rust-backend', env=env)
    log = '/out/plant-%s.log' % batch
    open(log, 'w').write(out)
    fails = re.findall(r'^test (\S+) \.\.\. FAILED', out, re.M)
    comp_err = len(re.findall(r'^error(\[E\d+\])?:', out, re.M))
    print('batch %s: cargo test rc=%d in %ds, %d failing tests, %d compile errors; log %s' % (batch, rc, time.time() - t0, len(fails), comp_err, log))
    for t in fails:
        m = re.search(r'---- %s stdout ----\n(.*?)\n\n' % re.escape(t), out, re.S)
        msg = m.group(1).strip().replace('\n', ' | ')[:420] if m else ''
        print('  RED %s :: %s' % (t, msg))
    if comp_err:
        for l in [l for l in out.splitlines() if l.startswith('error')][:6]:
            print('  COMPILE', l[:200])
    m = re.search(r'test result: (\w+)\. (\d+) passed; (\d+) failed', out)
    if m:
        print('  result:', m.group(0))


main()
