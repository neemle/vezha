#!/usr/bin/env python3
"""VEZHA-37 G1i QA plants runner (not CI).   plants.py BATCH [--only ID,ID] [--tests FILTERS] [--full] [--census] [--arch] [--clippy]

BASE (/t/base) is a copy of the tree under test; TREE (/t/q) is the tree the tests run in.  Before EVERY batch every file
any plant of any batch touches is restored from BASE, the plants of the batch are applied (a text that does not occur
exactly `count` times is a REFUSAL and nothing is run: a plant that changed nothing cannot print "survived"), every
workspace .rs is touched, and the tests run.  The report is the list of the failing tests with the first panic text."""
import sys, os, re, subprocess, time

BASE = os.environ.get('QA_BASE', '/t/base2')
TREE = os.environ.get('QA_TREE', '/t/q2')
S = 'rust-backend/crates/vezha-backend/src/'
GM = S + 'grpc_modes/'
HT = GM + 'hub_tunnels.rs'
ROOT = S + 'grpc_modes.rs'
CORPUS = S + 'source_corpus/grpc_modes_tests.rs'
PIN = GM + 'hub_tunnels/qa_g1i_tunnels_target_tests.rs'
WARN_MSG = 'tunnel closed: its consumer did not read for the whole bound while its channel was full'

P = {}
# --- the absence class: plants different from the dev's S01-S07, V1-V4, E01-E04, W01, M01, L0, G01, D01 ----------------
P['A'] = [
    ('Q01', HT, "        let id = self.next_remote_session.fetch_add(1, Ordering::Relaxed);\n",
     "        let id = self.next_remote_session.fetch_add(1, Ordering::Relaxed);\n        let _planted = std::env::var(\"VEZHA_PLANTED\");\n", 1, 'env read in track_remote_session'),
    ('Q02', HT, "        self.count_live_sessions(Some(server_id)).await\n",
     "        let _planted = std::net::TcpStream::connect(\"127.0.0.1:9\");\n        self.count_live_sessions(Some(server_id)).await\n", 1, 'std::net in live_session_counts_of'),
    ('Q03', HT, "        let mut counts = LiveSessionCounts::default();\n",
     "        let mut counts = LiveSessionCounts::default();\n        tokio::spawn(async {});\n", 1, 'tokio::spawn in count_live_sessions'),
    ('Q04', HT, "        let mut counts = LiveSessionCounts::default();\n",
     "        let mut counts = LiveSessionCounts::default();\n        std::thread::sleep(std::time::Duration::from_millis(1));\n", 1, 'std::thread::sleep in async count_live_sessions'),
    ('Q05', HT, "        // counted once per tunnel actually removed (VEZHA-171); the running total is in the line\n",
     "        let _ = std::fs::read(\"/nonexistent\");\n        // counted once per tunnel actually removed (VEZHA-171); the running total is in the line\n", 1, 'a swallowed Result in close_stalled_tunnel'),
    ('Q06', HT, "        let Some(stop_cmd) = stalled.stop_cmd else {\n",
     "        let _planted_clock = std::time::SystemTime::now();\n        let Some(stop_cmd) = stalled.stop_cmd else {\n", 1, 'SystemTime::now in close_stalled_tunnel'),
    ('Q07', HT, "        self.count_live_sessions(None).await\n",
     "        let _planted = format!(\"vezha.tunnel.out.{}\", 1);\n        self.count_live_sessions(None).await\n", 1, 'a NATS subject literal (another format than the dev S04)'),
    ('Q08', HT, "        let mut counts = LiveSessionCounts::default();\n",
     "        let mut counts = LiveSessionCounts::default();\n        let _planted_db: Option<tokio_postgres::Client> = None;\n", 1, 'a tokio_postgres type, no SQL literal'),
    ('Q09', HT, "impl AgentHub {\n    /// TEST ONLY (VEZHA-247): arms",
     "impl AgentHub {\n    pub(crate) async fn is_online(&self, _server_id: Uuid) -> bool {\n        false\n    }\n\n    /// TEST ONLY (VEZHA-247): arms", 1, 'a duplicate of hub_ingest::is_online in the child (E0592)'),
    ('Q10', HT, "impl AgentHub {\n    /// TEST ONLY (VEZHA-247): arms",
     "macro_rules! planted_impl {\n    () => {\n        impl AgentHub {\n            fn planted_by_macro(&self) {}\n        }\n    };\n}\nplanted_impl!();\n\nimpl AgentHub {\n    /// TEST ONLY (VEZHA-247): arms", 1, 'an impl made by a macro in the child'),
    ('Q11', HT, "        let mut counts = LiveSessionCounts::default();\n",
     "        let mut counts = LiveSessionCounts::default();\n        eprintln!(\"planted\");\n", 1, 'eprintln! in a moved method'),
    ('Q12', HT, "        let mut counts = LiveSessionCounts::default();\n",
     "        let mut counts = LiveSessionCounts::default();\n        let _planted_unsafe = unsafe { 1u8 };\n", 1, 'an unsafe block'),
    ('Q13', HT, "        let mut counts = LiveSessionCounts::default();\n",
     "        let mut counts = LiveSessionCounts::default();\n        let _planted_instant = std::time::Instant::now();\n", 1, 'Instant::now clock read'),
    ('Q14', HT, "        let mut counts = LiveSessionCounts::default();\n",
     "        let mut counts = LiveSessionCounts::default();\n        tracing::debug!(\"planted qualified\");\n", 1, 'a fully-qualified tracing::debug!'),
    ('Q15', HT, "        let mut counts = LiveSessionCounts::default();\n",
     "        let mut counts = LiveSessionCounts::default();\n        let _planted_key = \"vezha:telemetry:x\";\n", 1, 'a Redis key literal'),
    ('Q16', HT, "        let mut counts = LiveSessionCounts::default();\n",
     "        let mut counts = LiveSessionCounts::default();\n        let _planted_cmd = std::process::Command::new(\"true\");\n", 1, 'std::process::Command in a moved method'),
    ('Q17', ROOT, "mod hub_tunnels;\n", "mod hub_tunnels;\nimpl AgentHub {\n    pub(crate) async fn live_session_counts_of(&self, _s: Uuid) -> LiveSessionCounts {\n        LiveSessionCounts::default()\n    }\n}\n", 1, 'a duplicate method in the ROOT of a child method (E0592)'),
]
# --- visibility (a widening is never a compile error) -------------------------------------------------------------------
P['V'] = [
    ('X1', HT, "    pub(super) async fn close_stalled_tunnel(", "    pub async fn close_stalled_tunnel(", 1, 'close_stalled_tunnel pub(super) -> pub'),
    ('X2', HT, "    pub(super) async fn pass_tunnel_gate(", "    pub(crate) async fn pass_tunnel_gate(", 1, 'pass_tunnel_gate pub(super) -> pub(crate)'),
    ('X3', HT, "    async fn count_live_sessions(", "    pub(super) async fn count_live_sessions(", 1, 'the private count_live_sessions made pub(super) (a THIRD pub(super))'),
    ('X4', ROOT, "mod hub_tunnels;\n", "pub(crate) mod hub_tunnels;\n", 1, 'the module declaration widened to pub(crate)'),
    ('X5', ROOT, "    tunnel_senders: Arc<RwLock<HashMap<String, TunnelEntry>>>,\n", "    pub(crate) tunnel_senders: Arc<RwLock<HashMap<String, TunnelEntry>>>,\n", 1, 'a field of struct AgentHub widened'),
    ('X6', HT, "    pub(crate) fn track_remote_session(", "    pub fn track_remote_session(", 1, 'track_remote_session pub(crate) -> pub'),
    ('X7', ROOT, "mod hub_tunnels;\n", "pub(crate) use hub_tunnels::*;\nmod hub_tunnels;\n", 1, 'a glob of the file in the root'),
    ('X8', HT, "    pub(crate) async fn tunnel_count(&self) -> usize {", "    pub(super) async fn tunnel_count(&self) -> usize {", 1, 'a NARROWING pub(crate) -> pub(super) (compile?)'),
]
# --- tracing: the whole message / call --------------------------------------------------------------------------------
P['T'] = [
    ('T1', HT, '"tunnel closed: its consumer', '"tunnel stopped: its consumer', 1, 'the first words of the message'),
    ('T2', HT, 'while its channel was full",', 'while its channel was full.",', 1, 'a dot at the tail'),
    ('T3', HT, 'did not read for the whole bound', 'did not read  for the whole bound', 1, 'one more space inside'),
    ('T4', HT, '            total,\n            timeout_ms', '            total = total + 1,\n            timeout_ms', 1, 'the value of a field'),
    ('T5', HT, '            %server_id, session_id = %stalled.session_id, generation = stalled.generation,\n            total,\n',
     '            %server_id, generation = stalled.generation, session_id = %stalled.session_id,\n            total,\n', 1, 'two fields swapped'),
    ('T6', HT, '        warn!(\n', '        warn!(\n            target: "vezha_backend::grpc_modes",\n', 1, 'target override on the real event'),
    ('T7', HT, '            "tunnel closed: its consumer did not read for the whole bound while its channel was full",\n        );\n',
     '            "tunnel closed: its consumer did not read for the whole bound while its channel was full",\n        );\n        warn!("a second");\n', 1, 'a second warn!'),
    ('T8', HT, '        warn!(\n', '        info!(\n', 1, 'warn! made info!'),
    ('T9', HT, '"tunnel closed: its consumer did not read for the whole bound while its channel was full"', '"tunnel closed: its consumer did not read for the whole bound while its channel was full"', 1, 'CONTROL: no change (must stay green)'),
]
# --- anchors (a space after `fn` : the text no longer holds the anchor, the code still compiles) ---------------------
P['AN'] = [
    ('N1', HT, 'async fn live_session_counts(&self)', 'async fn  live_session_counts(&self)', 1, 'anchor 1 of 5'),
    ('N2', HT, 'async fn count_live_sessions(', 'async fn  count_live_sessions(', 1, 'anchor 2 of 5'),
    ('N3', HT, 'fn track_remote_session(', 'fn  track_remote_session(', 1, 'anchor 3 of 5'),
    ('N4', HT, 'async fn pass_tunnel_gate(', 'async fn  pass_tunnel_gate(', 1, 'anchor 4 of 5'),
    ('N5', HT, 'async fn close_stalled_tunnel(', 'async fn  close_stalled_tunnel(', 1, 'anchor 5 of 5'),
]
# --- position: an early test module -------------------------------------------------------------------------------
P['L'] = [
    ('L1', HT, 'use super::*;\n\nimpl AgentHub {\n    /// The live browser sessions', 'use super::*;\n\n#[cfg(test)]\nmod planted_early {}\n\nimpl AgentHub {\n    /// The live browser sessions', 1, 'an early test module under the use line'),
    ('L2', HT, 'use super::*;\n\nimpl AgentHub {\n    /// The live browser sessions', 'use super::*;\n\n#[cfg(test)]\nmod planted_early;\n\nimpl AgentHub {\n    /// The live browser sessions', 1, 'an early out-of-line test module declaration (no file: compile error expected too)'),
]


def sh(cmd, cwd=None, env=None):
    e = dict(os.environ)
    e.update(env or {})
    p = subprocess.run(cmd, shell=True, cwd=cwd, env=e, capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def main():
    batch = sys.argv[1]
    only = sys.argv[sys.argv.index('--only') + 1].split(',') if '--only' in sys.argv else None
    plants = P[batch] if batch in P else []
    if only:
        plants = [p for b in P.values() for p in b if p[0] in only]
    allfiles = sorted({p[1] for b in P.values() for p in b})
    for f in allfiles:
        src, dst = os.path.join(BASE, f), os.path.join(TREE, f)
        if open(src, newline='').read() != open(dst, newline='').read():
            open(dst, 'w', newline='').write(open(src, newline='').read())
    for pid, f, old, new, count, note in plants:
        path = os.path.join(TREE, f)
        s = open(path, encoding='utf-8', newline='').read()
        n = s.count(old)
        if n != count:
            print('REFUSED %s: %d occurrences of the old text, expected %d (%s)' % (pid, n, count, f))
            sys.exit(2)
        open(path, 'w', encoding='utf-8', newline='').write(s.replace(old, new))
        print('PLANT %s %s: %s' % (pid, f.split('/')[-1], note))
    sh("find %s -name '*.rs' -exec touch {} +" % (TREE + '/rust-backend'))
    env = {'CARGO_TARGET_DIR': '/target/r8g1iq', 'CARGO_HOME': '/cargo-home'}
    tag = (batch + ('-' + '_'.join(only) if only else '')).replace(',', '_')
    if '--arch' in sys.argv:
        t0 = time.time()
        rc, out = sh('bash scripts/ci/arch-gate.sh', cwd=TREE, env={'CARGO_TARGET_DIR': '/target/r8g1iq', 'CARGO_HOME': '/cargo-home'})
        tail = [l for l in out.splitlines() if l.strip()][-6:]
        print('ARCH gate rc=%d in %ds: %s' % (rc, time.time() - t0, ' || '.join(tail)[:700]))
        return
    if '--census' in sys.argv:
        t0 = time.time()
        rc, out = sh('cargo test -p vezha-adapter-redis -p vezha-adapter-nats --locked --offline', cwd=TREE + '/rust-backend', env=env)
        fails = re.findall(r'^test (\S+) \.\.\. FAILED', out, re.M)
        print('CENSUS adapters rc=%d in %ds: %d failing: %s' % (rc, time.time() - t0, len(fails), fails))
        for t in fails:
            m = re.search(r'---- %s stdout ----\n(.*?)\n\n' % re.escape(t), out, re.S)
            print('  RED %s :: %s' % (t, (m.group(1).strip().replace('\n', ' | ')[:300] if m else '')))
        return
    tests = 'source_corpus qa_g1i qa_g1h the_licence_paths_take_their_dates upstream_text_guard nats_wire_golden a_stalled_close_is_logged'
    if '--tests' in sys.argv:
        tests = sys.argv[sys.argv.index('--tests') + 1]
    if '--full' in sys.argv:
        cmd = 'cargo test -p vezha-backend --bin vezha-backend --locked --offline -- --test-threads 8'
    else:
        cmd = 'cargo test -p vezha-backend --bin vezha-backend --locked --offline -- --test-threads 8 %s' % tests
    t0 = time.time()
    rc, out = sh(cmd, cwd=TREE + '/rust-backend', env=env)
    log = '/w/pl-%s.log' % tag
    open(log, 'w').write(out)
    fails = re.findall(r'^test (\S+) \.\.\. FAILED', out, re.M)
    comp_err = len(re.findall(r'^error(\[E\d+\])?:', out, re.M))
    codes = sorted(set(re.findall(r'^error\[(E\d+)\]', out, re.M)))
    print('batch %s: cargo test rc=%d in %ds, %d failing tests, %d compile errors %s; log %s' % (tag, rc, time.time() - t0, len(fails), comp_err, codes, log))
    for t in fails:
        m = re.search(r'---- %s stdout ----\n(.*?)\n\n' % re.escape(t), out, re.S)
        msg = m.group(1).strip().replace('\n', ' | ')[:330] if m else ''
        print('  RED %s :: %s' % (t, msg))
    if comp_err:
        for l in [l for l in out.splitlines() if l.startswith('error')][:5]:
            print('  COMPILE', l[:200])
    m = re.search(r'test result: (\w+)\. (\d+) passed; (\d+) failed', out)
    if m:
        print('  result:', m.group(0))


main()
