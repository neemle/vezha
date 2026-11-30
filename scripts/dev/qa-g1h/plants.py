#!/usr/bin/env python3
"""G1h QA plants runner.  plants.py BATCH [--tests FILTERS|full] [--gate]

/t/plant is a copy of the tip; before EVERY batch every file any plant touches is restored from /t/tip, the plants of the
batch are applied (a text that does not occur exactly `count` times is a REFUSAL, nothing is run), every workspace .rs
is touched, and the tests run.  The report is the list of failing tests and the first panic text of each."""
import sys, os, re, subprocess, shutil, time, json

TIP = '/t/tip'
TREE = '/t/plant'
S = 'rust-backend/crates/vezha-backend/src/'
GM = S + 'grpc_modes/'

HC = GM + 'hub_commands.rs'
HI = GM + 'hub_ingest.rs'
HP = GM + 'hub_publish.rs'
HT = GM + 'hub_types.rs'
EV = GM + 'eviction.rs'
TG = GM + 'tunnel_guard.rs'
ROOT = S + 'grpc_modes.rs'

# id, file, old, new, count, class, note
P = {}

QG1C = S + 'source_corpus/grpc_modes_tests/qa_g1c.rs'
# files whose base is not the tip but the QA version (the tests this QA adds)
QG1E = S + 'source_corpus/grpc_modes_tests/qa_g1e.rs'
OVERLAY = {QG1C: '/w/qa_g1c_new.rs', QG1E: '/w/qa_g1e_new.rs'}

P['ZERO'] = []
P['FIX0'] = [
    ('F01', QG1C, "        let mut before = rest[line_start..at].trim();\n        // VEZHA-37 G1h QA (F-G1H-1): attributes on the same line (`#[cfg(test)] use other::Name;`) are not text before\n        // the statement: the named import of a glob name written that way was no statement for this reader\n        while before.starts_with(\"#[\") {\n            match before.find(']') {\n                Some(end) => before = before[end + 1..].trim_start(),\n                None => break,\n            }\n        }\n",
     "        let before = rest[line_start..at].trim();\n", 1, 'the use reader as it was before the QA fix', ''),
]

# --- the absence class: 14 plants different from the dev's 78 ---------------------------------------------------------
P['A'] = [
    ('Q01', HC, "        let command_id = Uuid::new_v4().to_string();\n        let (tx, rx) = oneshot::channel();\n        // Scope-key",
     "        let command_id = Uuid::new_v4().to_string();\n        tokio::time::sleep(StdDuration::from_millis(1)).await;\n        let (tx, rx) = oneshot::channel();\n        // Scope-key", 1,
     'tokio sleep in an async send path', ''),
    ('Q02', HI, "    pub async fn is_online(&self, server_id: Uuid) -> bool {\n",
     "    pub async fn is_online(&self, server_id: Uuid) -> bool {\n        std::thread::sleep(std::time::Duration::from_millis(1));\n", 1,
     'std::thread::sleep in async code', ''),
    ('Q03', HI, "    pub async fn connected_count(&self) -> usize {\n",
     "    pub async fn connected_count(&self) -> usize {\n        let _planted = std::env::var(\"VEZHA_PLANTED\");\n", 1,
     'env read', ''),
    ('Q04', HC, "    pub async fn fire_command(\n        &self,\n        server_id: Uuid,\n        cmd_type: i32,\n        params: HashMap<String, String>,\n    ) -> Result<(), String> {\n",
     "    pub async fn fire_command(\n        &self,\n        server_id: Uuid,\n        cmd_type: i32,\n        params: HashMap<String, String>,\n    ) -> Result<(), String> {\n        let _planted = self.connections.read().await.get(&server_id).unwrap();\n", 1,
     'unwrap() in a send path', ''),
    ('Q05', HT, "    pub(super) fn new(bound: StdDuration) -> Self {\n        Self {\n            bound_ms:",
     "    pub(super) fn new(bound: StdDuration) -> Self {\n        let _planted = std::net::TcpStream::connect(\"127.0.0.1:9\");\n        Self {\n            bound_ms:", 1,
     'std::net', ''),
    ('Q06', HT, "        let bound = StdDuration::from_millis(self.bound_ms.load(Ordering::Relaxed));\n        let mut probing = false;\n",
     "        let bound = StdDuration::from_millis(self.bound_ms.load(Ordering::Relaxed));\n        tokio::spawn(async {});\n        let mut probing = false;\n", 1,
     'tokio::spawn', ''),
    ('Q07', HT, "        let mut probing = false;\n        {\n            let mut pause = self.pause.lock().unwrap_or_else(PoisonError::into_inner);\n",
     "        let mut probing = false;\n        {\n            let planted = self.pause.lock().unwrap_or_else(PoisonError::into_inner);\n            tokio::task::yield_now().await;\n            drop(planted);\n            let mut pause = self.pause.lock().unwrap_or_else(PoisonError::into_inner);\n", 1,
     'a std Mutex guard held across an await (clippy await_holding_lock)', 'clippy'),
    ('Q08', EV, "pub(super) struct EvictionLog {",
     "const PLANTED_SQL: &str = \"INSERT INTO servers (id) VALUES ($1)\";\n\npub(super) struct EvictionLog {", 1,
     'a SQL literal in a file without a db handle', 'arch'),
    ('Q09', HI, "    pub async fn connected_count(&self) -> usize {\n",
     "    pub async fn connected_count(&self) -> usize {\n        let _planted = format!(\"vezha:telemetry:{}\", 1);\n", 1,
     'a Redis key literal', ''),
    ('Q10', TG, "fn remove_own_entry(\n", "fn planted_nats_handle(_client: &Option<async_nats::Client>) {}\n\nfn remove_own_entry(\n", 1,
     'an async_nats client type in a signature', ''),
    ('Q11', HP, "    /// The `SET` of a telemetry sample into Redis, bounded the same way (VEZHA-171).\n",
     "    /// The `SET` of a telemetry sample into Redis, bounded the same way (VEZHA-171).\n    #[allow(dead_code)]\n    fn planted_event(&self) {\n        info!(\"planted\");\n    }\n\n", 1,
     'a plain info! in a method file', ''),
    ('Q12', TG, "        if let Ok(mut g) = self.senders.try_write() {\n            remove_own_entry(&mut g, &self.session_id, &self.stream_ended);\n            return;\n        }\n",
     "        if let Ok(mut g) = self.senders.try_write() {\n            let _ = std::fs::read(\"/nonexistent\");\n            remove_own_entry(&mut g, &self.session_id, &self.stream_ended);\n            return;\n        }\n", 1,
     'a silently swallowed Result of std::fs in a Drop', ''),
    ('Q13', HT, "        let total = dropped.fetch_add(1, Ordering::Relaxed) + 1;\n",
     "        let total = dropped.fetch_add(1, Ordering::Relaxed) + 1;\n        let _planted = Status::internal(format!(\"{}\", std::io::Error::other(\"x\")));\n", 1,
     'Status::internal built from an upstream error text', ''),
    ('Q14', HC, "    ) -> Result<grpc::CommandResult, String> {\n        let res = tokio::time::timeout(StdDuration::from_secs(30), rx).await;\n",
     "    ) -> Result<grpc::CommandResult, String> {\n        let _planted_clock = std::time::SystemTime::now();\n        let res = tokio::time::timeout(StdDuration::from_secs(30), rx).await;\n", 1,
     'SystemTime::now in a moved method', ''),
    ('Q16', HP, "    /// TEST ONLY (VEZHA-171): the bound of one telemetry `SET` into Redis.\n",
     "    #[allow(dead_code)]\n    fn planted_clippy(v: &Vec<u8>) -> usize {\n        v.len()\n    }\n\n    /// TEST ONLY (VEZHA-171): the bound of one telemetry `SET` into Redis.\n", 1,
     'a clippy finding (ptr_arg) in a method file', 'clippy'),
    ('Q15', HC,"    pub async fn fire_command_on_tunnel(", "    pub async fn planted_block_on(&self) {\n        let _ = tokio::runtime::Handle::current().block_on(async {});\n    }\n\n    pub async fn fire_command_on_tunnel(", 1,
     'block_on inside an async method', ''),
]

# --- the widening class ------------------------------------------------------------------------------------------------
P['WA'] = [
    ('V01', HT, "    pub(super) generation: StreamGeneration,\n    /// Where the agent's bytes for this session go;", "    pub(crate) generation: StreamGeneration,\n    /// Where the agent's bytes for this session go;", 1, 'field TunnelEntry.generation to pub(crate)', ''),
    ('V02', HC, "    pub(super) async fn sender_of(", "    pub(crate) async fn sender_of(", 1, 'method sender_of to pub(crate)', ''),
    ('V03', EV, "pub(super) enum FlapVerdict", "pub enum FlapVerdict", 1, 'item FlapVerdict to pub', ''),
    ('V04', TG, "fn remove_own_entry(\n", "pub(super) fn remove_own_entry(\n", 1, 'private fn remove_own_entry to pub(super)', ''),
    ('V05', ROOT, "use eviction::*;", "pub(crate) use eviction::*;", 1, 'the plain glob of eviction to pub(crate)', ''),
]
P['WB'] = [
    ('V06', HT, "pub(super) struct TunnelEntry", "pub(crate) struct TunnelEntry", 1, 'item TunnelEntry to pub(crate)', ''),
    ('V07', HC, "    async fn send_to_agent(", "    pub(super) async fn send_to_agent(", 1, 'private method send_to_agent to pub(super)', ''),
    ('V08', EV, "    max: usize,\n    pub(super) by_server", "    pub(super) max: usize,\n    pub(super) by_server", 1, 'private field EvictionLog.max to pub(super)', ''),
    ('V09', ROOT, "pub(crate) use hub_types::*;", "pub use hub_types::*;", 1, 'the pub(crate) glob of hub_types to pub', ''),
    ('V10', TG, "    pub(super) fn of(", "    pub fn of(", 1, 'method TunnelHandle::of to pub', ''),
]
P['WC'] = [
    ('V11', HT, "const NATS_SESSION_ID_MAX", "const NATS_SESSION_ID_MAX", 1, 'placeholder', ''),
    ('V12', HI, "    pub(super) fn ingest_drop_reason(", "    pub(crate) fn ingest_drop_reason(", 1, 'method ingest_drop_reason to pub(crate)', ''),
    ('V13', HP, "    pub(super) async fn publish_to_nats_bounded(", "    pub async fn publish_to_nats_bounded(", 1, 'method publish_to_nats_bounded to pub', ''),
    ('V14', HT, "pub(super) const NATS_SESSION_ID_MAX", "pub(crate) const NATS_SESSION_ID_MAX", 1, 'const NATS_SESSION_ID_MAX to pub(crate)', ''),
    ('V15', EV, "    pub(super) fn sweep(", "    pub(crate) fn sweep(", 1, 'method EvictionLog::sweep to pub(crate)', ''),
]
P['WC'] = [p for p in P['WC'] if p[0] != 'V11']

# --- the tracing class: a changed message in each moved event ---------------------------------------------------------
P['T'] = [
    ('E01', HC, "agent stream dropped: a send to it found its channel full for the whole bound (the \\\n", "agent stream dropped: a send to it found its channel full for the whole bound (The \\\n", 1, 'message of the stuck-stream drop', ''),
    ('E02', HC, "command_result from wrong server_id; dropping", "command_result from wrong server_id; dropped", 1, 'message of the wrong-server result', ''),
    ('E03', HT, "a publish held the agent stream for the whole bound (the server is wedged or down); \\\n", "a publish held the agent stream for the whole bound (the server is wedged or down);  \\\n", 1, 'message of the publish-bound warning', ''),
    ('E04', TG, "TunnelGuard dropped outside a tokio runtime; entry not removed", "TunnelGuard dropped outside a tokio runtime; entry kept", 1, 'message of the TunnelGuard warning', ''),
]

# --- anchors: remove / duplicate -------------------------------------------------------------------------------------
P['AN'] = [
    ('N01', HP, "    pub(super) async fn publish_to_nats_bounded(", "    pub(super) async fn publish_to_nats_bounded_(", 1, 'rename the anchored fn (the callers must follow: compile error expected; plant shows the compiler is the killer)', ''),
    ('N02', HP, "    /// The `SET` of a telemetry sample into Redis, bounded the same way (VEZHA-171).\n",
     "    /// The `SET` of a telemetry sample into Redis, bounded the same way (VEZHA-171).\n    #[allow(dead_code)]\n    async fn publish_to_nats_bounded_dup(&self) -> &'static str {\n        \"async fn publish_to_nats_bounded(\"\n    }\n\n", 1, 'the anchor text a second time as a string literal', ''),
]


def sh(cmd, cwd=None, env=None, timeout=None):
    e = dict(os.environ)
    e.update(env or {})
    p = subprocess.run(cmd, shell=True, cwd=cwd, capture_output=True, text=True, env=e, timeout=timeout)
    return p.returncode, p.stdout + p.stderr


def check():
    bad = 0
    for b, lst in P.items():
        for pid, f, old, new, count, note, hint in lst:
            base = OVERLAY.get(f, os.path.join(TIP, f))
            n = open(base, encoding='utf-8', newline='').read().count(old)
            print('%-5s %-4s %s occurrences=%d expected=%d %s' % (b, pid, f.split('/')[-1], n, count, 'OK' if n == count else 'MISMATCH'))
            bad += n != count
    print('mismatches:', bad)


def main():
    batch = sys.argv[1]
    if batch == 'CHECK':
        check()
        return
    tests = 'qa_g1h source_corpus'
    gate = '--gate' in sys.argv
    full = '--full' in sys.argv
    if '--tests' in sys.argv:
        tests = sys.argv[sys.argv.index('--tests') + 1]
    plants = P[batch]
    if '--only' in sys.argv:
        only = sys.argv[sys.argv.index('--only') + 1].split(',')
        plants = [p for b in P.values() for p in b if p[0] in only]
    if '--exclude' in sys.argv:
        ex = sys.argv[sys.argv.index('--exclude') + 1].split(',')
        plants = [p for p in plants if p[0] not in ex]
    # restore every file any plant of ANY batch touches
    allfiles = sorted({p[1] for b in P.values() for p in b} | set(OVERLAY))
    for f in allfiles:
        src, dst = OVERLAY.get(f, os.path.join(TIP, f)), os.path.join(TREE, f)
        if open(src, newline='').read() != open(dst, newline='').read():
            shutil.copyfile(src, dst)
    for pid, f, old, new, count, note, hint in plants:
        path = os.path.join(TREE, f)
        s = open(path, encoding='utf-8', newline='').read()
        n = s.count(old)
        if n != count:
            print('REFUSED %s: %d occurrences of the old text, expected %d (%s)' % (pid, n, count, f))
            sys.exit(2)
        open(path, 'w', encoding='utf-8', newline='').write(s.replace(old, new))
        print('PLANT %s %s: %s' % (pid, f.split('/')[-1], note))
    rc, out = sh("find %s -name '*.rs' -exec touch {} +" % (TREE + '/rust-backend'))
    env = {'CARGO_TARGET_DIR': '/target/r8g1hq-mut', 'CARGO_HOME': '/cargo-home'}
    if '--clippy' in sys.argv:
        env3 = dict(env)
        env3['CARGO_TARGET_DIR'] = '/target/r8g1hq-mut-clippy'
        t0 = time.time()
        rc, out = sh('bash scripts/ci/clippy-gate.sh backend', cwd=TREE, env=env3)
        tail = [l for l in out.splitlines() if l.strip()][-8:]
        print('CLIPPY gate rc=%d in %ds: %s' % (rc, time.time() - t0, ' || '.join(tail)[:900]))
        return
    if '--census' in sys.argv:
        # the census crates read the backend sources at RUN time (no backend rebuild): redis and nats adapters, and the arch gate
        t0 = time.time()
        rc, out = sh('cargo test -p vezha-adapter-redis -p vezha-adapter-nats --locked --offline', cwd=TREE + '/rust-backend', env=env)
        fails = re.findall(r'^test (\S+) \.\.\. FAILED', out, re.M)
        print('CENSUS adapters rc=%d in %ds: %d failing: %s' % (rc, time.time() - t0, len(fails), fails))
        for t in fails:
            m = re.search(r'---- %s stdout ----\n(.*?)\n\n' % re.escape(t), out, re.S)
            print('  RED %s :: %s' % (t, (m.group(1).strip().replace('\n', ' | ')[:300] if m else '')))
        env2 = dict(env)
        env2['CARGO_TARGET_DIR'] = '/target/r8g1hq-mut-gates'
        t0 = time.time()
        rc, out = sh('bash scripts/ci/arch-gate.sh', cwd=TREE, env=env2)
        tail = [l for l in out.splitlines() if l.strip()][-6:]
        print('ARCH gate rc=%d in %ds: %s' % (rc, time.time() - t0, ' || '.join(tail)[:600]))
        return
    if full:
        cmd = 'cargo test -p vezha-backend --bin vezha-backend --locked --offline -- --test-threads 8'
    else:
        cmd = 'cargo test -p vezha-backend --bin vezha-backend --locked --offline -- --test-threads 8 %s' % tests
    t0 = time.time()
    rc, out = sh(cmd, cwd=TREE + '/rust-backend', env=env)
    log = '/w/plant-%s.log' % batch
    open(log, 'w').write(out)
    fails = re.findall(r'^test (\S+) \.\.\. FAILED', out, re.M)
    comp_err = len(re.findall(r'^error(\[E\d+\])?:', out, re.M))
    print('batch %s: cargo test rc=%d in %ds, %d failing tests, %d compile errors; log %s' % (batch, rc, time.time() - t0, len(fails), comp_err, log))
    # first panic text of each failing test
    for t in fails:
        m = re.search(r'---- %s stdout ----\n(.*?)\n\n' % re.escape(t), out, re.S)
        msg = m.group(1).strip().replace('\n', ' | ')[:360] if m else ''
        print('  RED %s :: %s' % (t, msg))
    if comp_err:
        for l in [l for l in out.splitlines() if l.startswith('error')][:6]:
            print('  COMPILE', l[:200])
    m = re.search(r'test result: (\w+)\. (\d+) passed; (\d+) failed', out)
    if m:
        print('  result:', m.group(0))


main()
