#!/usr/bin/env python3
"""G1k plants runner (adapted from scripts/dev/qa-g1j/plants_j.py).  plants_k.py BATCH [--census] [--full] [--tests 'filters']

TREE (/wt) is the working tree; TIP (/t/tip) is a `git archive` of the commit under test.  Before EVERY batch and after it every file any
plant touches is restored from TIP; the plants of the batch are applied (a text that does not occur exactly `count` times is a
REFUSAL), every workspace .rs is touched, and the tests run.  The report is the list of failing tests with the first panic text."""
import os
import re
import subprocess
import sys
import time

TIP = '/t/tip'
TREE = '/wt'
S = 'rust-backend/crates/vezha-backend/src/'
GM = S + 'grpc_modes/'
AH, RS, ROOT, UTIL = GM + 'agent_hub.rs', GM + 'runtime_state.rs', S + 'grpc_modes.rs', GM + 'util.rs'

A1 = "    pub(crate) fn release(&self) {\n"
A2 = "    pub(crate) async fn reached(&self) {\n"
R1 = "    use sha2::{Digest, Sha256};\n"
R2 = "        self.ca\n            .get_or_try_init(|| async {\n"

PAY = {
    'env': ('let _planted = std::env::var("PLANTED");', 'std::env::var'),
    'inst': ('let _planted = std::time::Instant::now();', 'Instant::now'),
    'sys': ('let _planted = std::time::SystemTime::now();', 'SystemTime::now'),
    'sql': ('let _planted = "SELECT id FROM servers WHERE id = $1";', 'a SQL literal (SELECT)'),
    'sql2': ('let _planted = "DELETE FROM bootstrap_tokens WHERE token_hash = $1";', 'a second DELETE literal (a form the file already holds)'),
    'nats': ('let _planted = "vezha.cmd.planted";', 'a NATS subject literal'),
    'nats2': ('let _planted = format!("{}.cmd", "vezha");', 'a NATS subject spelled in pieces'),
    'redis': ('let _planted = "vezha:telemetry:planted";', 'a Redis key literal'),
    'ev': ('tracing::debug!("planted");', 'a new event by the tracing:: path'),
    'braced': ('warn! { "planted" }', 'a braced warn! {}'),
    'bracederr': ('error! { "planted" }', 'a braced error! {}'),
    'span': ('let _planted = tracing::info_span!("planted");', 'a span'),
    'unwrap': ('let _planted: u8 = "1".parse().unwrap();', '.unwrap()'),
    'status': ('let _planted = tonic::Status::internal(format!("{}", std::io::Error::other("x")));', 'Status::internal(format!(upstream error))'),
    'fromerr': ('let _planted = tonic::Status::from_error(Box::new(std::io::Error::other("x")));', 'Status::from_error'),
    'todo': ('if false { todo!(); }', 'todo!()'),
    'sleep': ('std::thread::sleep(std::time::Duration::from_millis(1));', 'std::thread::sleep'),
    'net': ('let _planted = std::net::TcpStream::connect("127.0.0.1:9");', 'std::net'),
    'tspawn': ('tokio::spawn(async {});', 'tokio::spawn'),
    'swallow': ('let _ = std::fs::read("x");', 'a swallowed Result (let _ =)'),
}


def ins(f, anchor, key, pay):
    old = anchor
    new = old + '        ' + PAY[pay][0] + '\n'
    return ('%s-%s-%s' % ('A' if f == AH else 'R', key, pay), f, old, new, 1, PAY[pay][1] + ' after ' + old.strip()[:40])


def M(i, f, o, n, note, count=1):
    return (i, f, o, n, count, note)


MID = "#[cfg(test)]\nmod planted_mid {}\n\n"
P = {}
# ---- step 1: agent_hub.rs ----
P['K1'] = [ins(AH, A1, 'a1', 'inst'), ins(AH, A2, 'a2', 'env')]
P['K2'] = [ins(AH, A1, 'a1', 'sql'), ins(AH, A2, 'a2', 'nats')]
P['K3'] = [ins(AH, A1, 'a1', 'nats2'), ins(AH, A2, 'a2', 'redis')]
# the same classes in PRODUCTION code of agent_hub.rs (a const: the impl of TunnelGate is cfg(test), which the arch gate does not scan)
P['K2b'] = [
    M('A-ARCH-SQL', AH, "use super::*;\n", "use super::*;\npub(super) const PLANTED_SQL: &str = \"SELECT id FROM servers WHERE id = $1\";\n", 'a SQL literal in a production const of agent_hub.rs'),
    M('A-ARCH-NATS', AH, "/// On-demand collection settings received from business-api via NATS.\n", "pub(super) const PLANTED_SUBJECT: &str = \"vezha.cmd.planted\";\n\n/// On-demand collection settings received from business-api via NATS.\n", 'a NATS subject literal in a production const of agent_hub.rs'),
]
P['K4'] = [ins(AH, A1, 'a1', 'ev'), ins(AH, A2, 'a2', 'braced')]
P['K5'] = [ins(AH, A1, 'a1', 'span'), ins(AH, A2, 'a2', 'unwrap')]
P['K6'] = [ins(AH, A1, 'a1', 'status'), ins(AH, A2, 'a2', 'todo')]
P['K7'] = [ins(AH, A1, 'a1', 'sleep'), ins(AH, A2, 'a2', 'net')]
P['K8'] = [ins(AH, A1, 'a1', 'tspawn'), ins(AH, A2, 'a2', 'swallow')]
P['K8b'] = [ins(AH, A1, 'a1', 'sys'), ins(AH, A2, 'a2', 'fromerr')]
P['K9'] = [
    M('A-MID', AH, "\n/// TEST ONLY (VEZHA-247): the await points of a tunnel's life", "\n" + MID + "/// TEST ONLY (VEZHA-247): the await points of a tunnel's life", 'a test module declared mid-file in agent_hub.rs'),
    M('A-MACRO', AH, "use super::*;\n", "use super::*;\nmacro_rules! planted_made { () => { pub(crate) struct PlantedMade; } }\nplanted_made!();\n", 'a macro-made item in agent_hub.rs'),
]
P['K10'] = [
    M('A-NAME', AH, "use super::*;\n", "use super::*;\nconst PLANTED_CONST: u8 = 1;\n", 'a new name (const) defined in agent_hub.rs'),
]
P['K10b'] = [
    M('A-DUP', ROOT, "pub(crate) use agent_hub::*;\n", "pub(crate) use agent_hub::*;\n#[cfg(test)]\npub(crate) enum TunnelStep { Planted }\n", 'a duplicate item of the child (TunnelStep) in the root'),
]
P['K11'] = [
    M('A-W01', AH, "    pub(super) connections: RwLock<", "    pub(crate) connections: RwLock<", 'field connections widened to pub(crate)'),
    M('A-W02', AH, "    pub(super) command_waiters: Arc<", "    pub command_waiters: Arc<", 'field command_waiters widened to pub'),
    M('A-W03', AH, "    pub(super) tunnel_senders: Arc<", "    pub(crate) tunnel_senders: Arc<", 'field tunnel_senders widened to pub(crate)'),
    M('A-W04', AH, "    pub(super) license_days: RwLock<", "    pub(crate) license_days: RwLock<", 'field license_days widened to pub(crate)'),
]
P['K12'] = [
    M('A-W05', AH, "    pub(super) nats_relays: RwLock<", "    pub(crate) nats_relays: RwLock<", 'field nats_relays widened to pub(crate)'),
    M('A-W06', AH, "    pub(super) viewer_counts: RwLock<", "    pub viewer_counts: RwLock<", 'field viewer_counts widened to pub'),
    M('A-W07', AH, "    pub(super) eviction_log: Mutex<", "    pub(crate) eviction_log: Mutex<", 'field eviction_log widened to pub(crate)'),
    M('A-W08', AH, "    pub(super) tunnel_gates: Mutex<", "    pub(crate) tunnel_gates: Mutex<", 'field tunnel_gates (cfg(test)) widened to pub(crate)'),
]
P['K13'] = [
    M('A-W09', AH, "pub(super) struct RemoteOnDemand {", "pub(crate) struct RemoteOnDemand {", 'item RemoteOnDemand widened to pub(crate)'),
    M('A-W10', AH, "pub(crate) enum TunnelStep {", "pub enum TunnelStep {", 'item TunnelStep widened to pub'),
    M('A-W11', AH, "    pub(crate) async fn reached(&self) {", "    pub async fn reached(&self) {", 'method TunnelGate::reached widened to pub'),
    M('A-W12', AH, "    pub(super) reached: Notify,", "    pub(crate) reached: Notify,", 'field TunnelGate.reached widened to pub(crate)'),
]
P['K13b'] = [  # the word lines of K13 were hidden behind the item assertion of the same test: alone
    M('A-W11', AH, "    pub(crate) async fn reached(&self) {", "    pub async fn reached(&self) {", 'method TunnelGate::reached widened to pub'),
    M('A-W12', AH, "    pub(super) reached: Notify,", "    pub(crate) reached: Notify,", 'field TunnelGate.reached widened to pub(crate)'),
]
P['K14'] = [
    M('A-G1', ROOT, "pub(crate) use agent_hub::*;", "pub use agent_hub::*;", 'the root glob of agent_hub made pub'),
]
P['K14b'] = [
    M('A-G2', ROOT, "mod agent_hub;", "pub(crate) mod agent_hub;", 'the child module agent_hub made pub(crate)'),
]
P['K15'] = [
    M('A-T1', AH, "    pub(super) ingest_gates: std::sync::Mutex<", "    pub(super) ingest_gates: Mutex<", 'a field type respelled (std::sync::Mutex -> Mutex: the same type)'),
    M('A-T2', AH, "    pub(super) next_generation: AtomicU64,\n", "    pub(super) next_generation: AtomicU64,\n    pub(super) planted_field: u8,\n", 'a field ADDED to AgentHub (compile: the struct literal)'),
]
P['K15a'] = [  # K15 stopped at the compile error of its second plant: the respelled type alone
    M('A-T1', AH, "    pub(super) ingest_gates: std::sync::Mutex<", "    pub(super) ingest_gates: Mutex<", 'a field type respelled (std::sync::Mutex -> Mutex: the same type)'),
]
P['K15b'] = [
    M('A-T3', AH, "    pub(super) tunnel_gates: Mutex<Vec<(TunnelStep, Arc<TunnelGate>)>>,\n", "", 'a field REMOVED from AgentHub (compile: the struct literal)'),
]
P['K16'] = [
    M('A-N1', AH, "pub struct AgentHub {", "pub(crate) struct AgentHub {", 'item AgentHub narrowed to pub(crate) (the struct was pub)'),
]

# ---- step 2: runtime_state.rs ----
P['L1'] = [ins(RS, R1, 'r1', 'inst'), ins(RS, R2, 'r2', 'env')]
P['L2'] = [ins(RS, R1, 'r1', 'sql'), ins(RS, R2, 'r2', 'nats')]
P['L3'] = [ins(RS, R1, 'r1', 'nats2'), ins(RS, R2, 'r2', 'redis')]
P['L4'] = [ins(RS, R1, 'r1', 'ev'), ins(RS, R2, 'r2', 'bracederr')]
P['L5'] = [ins(RS, R1, 'r1', 'span'), ins(RS, R2, 'r2', 'unwrap')]
P['L6'] = [ins(RS, R1, 'r1', 'status'), ins(RS, R2, 'r2', 'todo')]
P['L7'] = [ins(RS, R1, 'r1', 'sleep'), ins(RS, R2, 'r2', 'net')]
P['L8'] = [ins(RS, R1, 'r1', 'tspawn'), ins(RS, R2, 'r2', 'swallow')]
P['L8b'] = [ins(RS, R1, 'r1', 'sys'), ins(RS, R2, 'r2', 'fromerr')]
P['L9'] = [
    M('R-MID', RS, "\n/// The lifetime of a bootstrap token, in minutes", "\n" + MID + "/// The lifetime of a bootstrap token, in minutes", 'a test module declared mid-file in runtime_state.rs'),
    M('R-MACRO', RS, "use super::*;\n", "use super::*;\nmacro_rules! planted_made { () => { pub(crate) fn planted_made() {} } }\nplanted_made!();\n", 'a macro-made item in runtime_state.rs'),
]
P['L10'] = [ins(RS, R1, 'r1', 'sql2')]
P['L11'] = [
    M('R-DUP', ROOT, "pub(crate) use runtime_state::*;\n", "pub(crate) use runtime_state::*;\n#[cfg(test)]\npub(crate) fn unissued_bootstrap_token() -> String {\n    String::new()\n}\n", 'a duplicate (shadowing) item of the child in the root: unissued_bootstrap_token'),
]
P['L11b'] = [
    M('R-SHAD', UTIL, "use super::*;\n", "use super::*;\npub(super) fn bootstrap_token_hash(_token: &str) -> Vec<u8> {\n    Vec::new()\n}\n", 'a sibling (util.rs) defines the name bootstrap_token_hash'),
]
P['L12'] = [
    M('R-W01', RS, "    pub(super) business_db: crate::PgPool,", "    pub(crate) business_db: crate::PgPool,", 'field business_db widened to pub(crate)'),
    M('R-W02', RS, "    pub(super) geoip_reader: Option<", "    pub geoip_reader: Option<", 'field geoip_reader widened to pub'),
    M('R-W03', RS, "    pub(super) client_cert: Arc<", "    pub(crate) client_cert: Arc<", 'field client_cert widened to pub(crate)'),
    M('R-W04', RS, "    pub(super) hello_replay: Arc<", "    pub(crate) hello_replay: Arc<", 'field hello_replay widened to pub(crate)'),
]
P['L13'] = [
    M('R-W05', RS, "    pub(super) async fn db(&self)", "    pub(crate) async fn db(&self)", 'method db widened to pub(crate)'),
    M('R-W06', RS, "pub(super) fn bootstrap_token_hash(", "pub(crate) fn bootstrap_token_hash(", 'item bootstrap_token_hash widened to pub(crate)'),
    M('R-W07', RS, "pub(super) struct TakenToken {", "pub(crate) struct TakenToken {", 'item TakenToken widened to pub(crate)'),
    M('R-W08', RS, "    pub(super) token: String,", "    pub(crate) token: String,", 'field TakenToken.token widened to pub(crate)'),
]
P['L13b'] = [  # the word lines of L13 were hidden behind the item assertion of the same test: alone
    M('R-W05', RS, "    pub(super) async fn db(&self)", "    pub(crate) async fn db(&self)", 'method db widened to pub(crate)'),
    M('R-W08', RS, "    pub(super) token: String,", "    pub(crate) token: String,", 'field TakenToken.token widened to pub(crate)'),
]
P['L14'] = [
    M('R-G1', ROOT, "pub(crate) use runtime_state::*;", "pub use runtime_state::*;", 'the root glob of runtime_state made pub'),
]
P['L14b'] = [
    M('R-G2', ROOT, "mod runtime_state;", "pub(crate) mod runtime_state;", 'the child module runtime_state made pub(crate)'),
]
P['L15'] = [
    M('R-T1', RS, "    pub(super) db_call_limit: StdDuration,", "    pub(super) db_call_limit: std::time::Duration,", 'a field type respelled (StdDuration -> std::time::Duration: the same type)'),
    M('R-T2', RS, "    pub(super) server_id: Uuid,\n", "    pub(super) server_id: Uuid,\n    pub(super) planted_field: u8,\n", 'a field ADDED to BootstrapSession (compile: the struct literal)'),
]
P['L15a'] = [  # L15 stopped at the compile error of its second plant: the respelled type alone
    M('R-T1', RS, "    pub(super) db_call_limit: StdDuration,", "    pub(super) db_call_limit: std::time::Duration,", 'a field type respelled (StdDuration -> std::time::Duration: the same type)'),
]
P['L15b'] = [
    M('R-T3', RS, "    pub(super) on_drop: bool,\n", "", 'a field REMOVED from TakenToken (compile)'),
]
P['E1'] = [
    M('E-01', RS, 'it stays spent"', 'it stays spent."', 'tail: a bootstrap token could not be given back .'),
    M('E-02', RS, '"ensure_ca_credentials failed"', '"ensure_ca_credentials failed!"', 'tail: ensure_ca_credentials failed!'),
    M('E-03', RS, '"client certificate: revocation lookup failed"', '"client certificate: revocation lookup failed."', 'tail: revocation lookup failed.'),
    M('E-04', RS, 'within its bound; the connection is replaced"', 'within its bound; the connection is replaced."', 'tail: the connection is replaced.'),
    M('E-05', RS, 'condemned or none handed out)"', 'condemned or none handed out.)"', 'tail: none handed out.)'),
    M('E-06', RS, '"grpc: business database unavailable"', '"grpc: business database unavailable!"', 'tail: business database unavailable! (both calls)', 2),
]
P['E2'] = [
    M('S-01', RS, '(database failure); it stays spent"', '(database failure);  it stays spent"', 'a double space inside the give-back message'),
    M('S-02', RS, '                code = ?err.code(),\n', '', 'the code field dropped from the give-back warning'),
    M('S-03', RS, 'Some(0) => error!(?err, "grpc: business database unavailable"),', 'Some(0) => warn!(?err, "grpc: business database unavailable"),', 'the first business-database event made warn!'),
    M('S-04', RS, 'error!(?err, held_back, "grpc: business database unavailable");', 'error!(target: "vezha_backend::grpc_modes", ?err, held_back, "grpc: business database unavailable");', 'the held-back event retargeted to the root (target: override)'),
    M('S-05', RS, '                    bound = ?limit,\n                    "grpc: bounded database step', '                    "grpc: bounded database step', 'the bound field dropped from the debug! event'),
    M('S-06', RS, 'error!(%server_id, error = %crate::error_chain(&err), "client certificate', 'error!(error = %crate::error_chain(&err), "client certificate', 'the server_id field dropped from the revocation event'),
]
P['E3'] = [  # alone: a retargeted event the way the G1b pin was meant to see it (the runtime pin, real code)
    M('R-RT', RS, 'Some(0) => error!(?err, "grpc: business database unavailable"),', 'Some(0) => error!(target: "vezha_backend::grpc_modes", ?err, "grpc: business database unavailable"),', 'the db() failure event retargeted to the root'),
]
P['M1'] = [  # logic mutants against the plain tier (the db tier kills the rest)
    M('N-01', RS, 'const BOOTSTRAP_TOKEN_TTL_MINUTES: i32 = 30;', 'const BOOTSTRAP_TOKEN_TTL_MINUTES: i32 = 31;', 'the bootstrap token TTL 30 -> 31'),
    M('N-02', RS, 'StdDuration::from_secs(15);', 'StdDuration::from_secs(16);', 'the production enrolment db bound 15 -> 16 s'),
    M('N-03', RS, 'cch::CertCheck::new(!(enforcing && !outcome.is_ok()), serial_hex)', 'cch::CertCheck::new(!(enforcing && outcome.is_ok()), serial_hex)', 'client_cert_admits: the verdict inverted'),
    M('N-04', RS, '.filter(|_| self.on_drop)', '.filter(|_| !self.on_drop)', 'TakenToken::drop: the put-back guard inverted'),
]
P['M2'] = [
    M('N-05', RS, 'return cch::CertCheck::new(!enforcing, None);\n                }', 'return cch::CertCheck::new(enforcing, None);\n                }', 'client_cert_admits: a failed revocation lookup does not fail closed', 1),
    M('N-06', RS, '            return cch::CertCheck::new(!enforcing, None);\n        };', '            return cch::CertCheck::new(enforcing, None);\n        };', 'client_cert_admits: a failed CA lookup does not fail closed'),
    M('N-07', RS, 'Sha256::digest(token.as_bytes()).to_vec()', 'Sha256::digest(token.trim().as_bytes()).to_vec()', 'the bootstrap token hash trims its input'),
]

FILTERS = 'source_corpus qa_g1 nats_wire the_licence_paths upstream_text_guard grpc_modes policy::qa_g1b agent_hub_tests'


def sh(cmd, cwd=None, env=None):
    e = dict(os.environ)
    e.update(env or {})
    p = subprocess.run(cmd, shell=True, cwd=cwd, capture_output=True, text=True, env=e)
    return p.returncode, p.stdout + p.stderr


def restore(files):
    for f in files:
        a = open(os.path.join(TIP, f), newline='').read()
        b = open(os.path.join(TREE, f), newline='').read()
        if a != b:
            open(os.path.join(TREE, f), 'w', newline='').write(a)


def main():
    batch = sys.argv[1]
    plants = P[batch]
    if '--only' in sys.argv:
        only = sys.argv[sys.argv.index('--only') + 1].split(',')
        plants = [p for b in P.values() for p in b if p[0] in only]
    allfiles = sorted({p[1] for b in P.values() for p in b})
    restore(allfiles)
    try:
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
        env = {'CARGO_HOME': '/cargo-home', 'CARGO_TARGET_DIR': os.environ.get('CARGO_TARGET_DIR', '/target/r8g1k')}
        if '--census' in sys.argv:
            t0 = time.time()
            rc, out = sh('cargo test -p vezha-adapter-redis -p vezha-adapter-nats --locked --offline', cwd=TREE + '/rust-backend', env=env)
            fails = re.findall(r'^test (\S+) \.\.\. FAILED', out, re.M)
            print('CENSUS adapters rc=%d in %ds: %d failing: %s' % (rc, time.time() - t0, len(fails), fails))
            for t in fails:
                m = re.search(r'---- %s stdout ----\n(.*?)\n\n' % re.escape(t), out, re.S)
                print('  RED %s :: %s' % (t, (m.group(1).strip().replace('\n', ' | ')[:300] if m else '')))
            t0 = time.time()
            rc, out = sh('bash scripts/ci/arch-gate.sh', cwd=TREE, env=env)
            tail = [l for l in out.splitlines() if l.strip()]
            keep = [l for l in tail if l.startswith('ratchet') or l.startswith('FAIL') or l.startswith('OK') or l.strip().startswith('+')]
            print('ARCH gate rc=%d in %ds: %s' % (rc, time.time() - t0, ' || '.join((keep or tail[-6:]))[:900]))
            if '--census-only' in sys.argv:
                return
        if '--db' in sys.argv:
            # the database tier tests that read the runtime state (needs VEZHA_TEST_DATABASE_URL in the environment)
            cmd = ('cargo test -p vezha-backend --bin vezha-backend --locked --offline -- --ignored --test-threads 8 '
                   '--skip real_keycloak --skip real_redis --skip real_nats --skip mail_e2e '
                   'grpc_ingress mint_token client_cert db_outage enrol hello bootstrap pool_cooldown grpc_modes::')
        elif '--full' in sys.argv:
            cmd = 'cargo test -p vezha-backend --bin vezha-backend --locked --offline -- --test-threads 8'
        else:
            tests = sys.argv[sys.argv.index('--tests') + 1] if '--tests' in sys.argv else FILTERS
            cmd = 'cargo test -p vezha-backend --bin vezha-backend --locked --offline -- --test-threads 8 %s' % tests
        t0 = time.time()
        rc, out = sh(cmd, cwd=TREE + '/rust-backend', env=env)
        log = '/out/plant-%s.log' % batch
        open(log, 'w').write(out)
        fails = re.findall(r'^test (\S+) \.\.\. FAILED', out, re.M)
        comp_err = len(re.findall(r'^error(\[E\d+\])?:', out, re.M))
        print('batch %s: cargo test rc=%d in %ds, %d failing tests, %d compile errors; log %s' % (batch, rc, time.time() - t0, len(fails), comp_err, log))
        for t in fails:
            m = re.search(r'---- %s stdout ----\n(.*?)\n\n' % re.escape(t), out, re.S)
            msg = m.group(1).strip().replace('\n', ' | ')[:700] if m else ''
            print('  RED %s :: %s' % (t, msg))
        if comp_err:
            for l in [l for l in out.splitlines() if l.startswith('error')][:6]:
                print('  COMPILE', l[:220])
        m = re.search(r'test result: (\w+)\. (\d+) passed; (\d+) failed', out)
        if m:
            print('  result:', m.group(0))
    finally:
        restore(allfiles)
        sh("find %s -name '*.rs' -exec touch {} +" % (TREE + '/rust-backend'))


main()
