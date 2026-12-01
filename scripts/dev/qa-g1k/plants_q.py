#!/usr/bin/env python3
"""G1k QA plants runner. usage: plants_q.py ID [ID ...]   (ids from the table PLANTS; 'all' = every id)

TREE (/w/p) is the plant tree; SNAP (/t/mq) holds the pristine copy of every file a plant touches. Before and after EVERY plant the touched
files are restored from SNAP. A plant text that does not occur exactly `count` times is a REFUSAL. mode 'text' runs the already built test
binary (the corpus tests read the sources by path at run time); mode 'build' rebuilds the test binary first (a compile error is a kill by the
compiler); 'db' tests run with --ignored against the Postgres of the lane."""
import os, re, subprocess, sys, time, glob

TREE = '/w/p'
SNAP = '/t/mq'
S = 'rust-backend/crates/vezha-backend/src/'
GM = S + 'grpc_modes/'
AH, RS, ROOT, UTIL = GM + 'agent_hub.rs', GM + 'runtime_state.rs', S + 'grpc_modes.rs', GM + 'util.rs'
SV = GM + 'services.rs'
HT = GM + 'hub_tunnels.rs'

CORPUS = ['source_corpus', 'qa_g1', 'nats_wire', 'upstream_text_guard', 'grpc_modes_tests', 'policy::qa_g1b', 'agent_hub_tests']
DBF = ['grpc_ingress', 'mint_token', 'client_cert', 'db_outage', 'enrol', 'hello', 'bootstrap', 'pool_cooldown', 'grpc_modes::']
MINT = ['mint_token_tests']
CERT = ['client_cert_tests']
OUTAGE = ['db_outage_tests', 'pool_cooldown_tests', 'identity_rotation_sweep_tests']

# id: (file, old, new, count, mode, [filter sets: (filters, db?)], note)
PLANTS = {}


def P(i, f, old, new, mode, runs, note, count=1):
    PLANTS[i] = (f, old, new, count, mode, runs, note)


# ---- token and certificate LOGIC (database tier) -------------------------------------------------------------------------------
P('T01', RS, 'WHERE token_hash = $1 AND server_id = $2 AND expires_at > now() \\\n', 'WHERE token_hash = $1 AND expires_at > now() \\\n', 'build', [(MINT, False), (MINT, True), (DBF, True)],
  'the take no longer keyed by the server (the server_id predicate dropped from the DELETE)')
# (with the predicate dropped $2 is unused: Postgres rejects the statement; T01b keeps $2 in use)
P('T01b', RS, 'WHERE token_hash = $1 AND server_id = $2 AND expires_at > now() \\\n', 'WHERE token_hash = $1 AND ($2::uuid IS NULL OR true) AND expires_at > now() \\\n', 'build', [(MINT, False), (MINT, True), (DBF, True)],
  'the take no longer keyed by the server ($2 kept in use but never compared)')
P('T02', RS, 'WHERE token_hash = $1 AND server_id = $2 AND expires_at > now() \\\n', 'WHERE token_hash = $1 AND server_id = $2 \\\n', 'build', [(MINT, False), (MINT, True), (DBF, True)],
  'the take no longer checks the expiry (the predicate removed)')
P('T03', RS, 'VALUES ($1, $2, now() + make_interval(mins => $3))', 'VALUES ($1, $2, now() + make_interval(secs => $3))', 'build', [(MINT, False), (MINT, True), (DBF, True)],
  'the issue sets 30 SECONDS instead of 30 minutes')
P('T04', RS, 'let hash = bootstrap_token_hash(&token);\n        let db = self.db().await?;', 'let hash = token.clone().into_bytes();\n        let db = self.db().await?;', 'build', [(MINT, False), (MINT, True), (DBF, True)],
  'the issue stores the token itself (not its hash)')
P('T05', RS, 'ON CONFLICT (token_hash) DO NOTHING', 'ON CONFLICT (token_hash) DO UPDATE SET expires_at = EXCLUDED.expires_at', 'build', [(MINT, False), (MINT, True), (DBF, True)],
  'the put-back overwrites a row that is present (compare-and-restore turned into an upsert)')
P('T06', RS, 'SELECT $1, $2, $3::timestamptz WHERE $3::timestamptz > now() \\\n', "SELECT $1, $2, now() + interval '30 minutes' WHERE $3::timestamptz > now() \\\n", 'build', [(MINT, False), (MINT, True), (DBF, True)],
  'the put-back extends the lifetime (a fresh 30 minutes instead of the original expiry)')
P('T07', RS, 'SELECT $1, $2, $3::timestamptz WHERE $3::timestamptz > now() \\\n', 'SELECT $1, $2, $3::timestamptz WHERE true OR $3::timestamptz > now() \\\n', 'build', [(MINT, False), (MINT, True), (DBF, True)],
  'the put-back resurrects an expired token (the expiry predicate always true)')
P('T08', RS, 'if let Some(session) = self.session.take() {\n            self.state', 'if let Some(session) = self.session.clone() {\n            self.state', 'build', [(MINT, False), (MINT, True), (DBF, True)],
  'give_back clones the session instead of taking it (the token could be given back more than once)')
P('T09', RS, '    pub(super) fn spent(&mut self) {\n        self.session = None;\n    }', '    pub(super) fn spent(&mut self) {\n        let _ = &self.session;\n    }', 'build', [(MINT, False), (MINT, True), (DBF, True)],
  'spent() no longer clears the session (a token that must stay spent can come back on drop)')
P('T10', RS, '        let Some(session) = self.session.take().filter(|_| self.on_drop) else {', '        let Some(session) = self.session.take() else {', 'build', [(MINT, False), (MINT, True), (DBF, True)],
  'the drop guard ignores on_drop (a call past the secret store puts the token back)')
P('T11', RS, 'Ok(revoked) => revoked,', 'Ok(_) => false,', 'build', [(CERT, False), (CERT, True), (DBF, True)],
  'a revoked certificate is never seen as revoked (the lookup result ignored)')
P('T12', RS, 'self.ca\n            .get_or_try_init', 'self.ca\n            .get_or_try_init', 'build', [(OUTAGE, True)], 'placeholder (not used)')
del PLANTS['T12']
P('T13', RS, 'fixed(Code::Internal, "[0x000C0010] CA initialisation failed")', 'fixed(Code::Unavailable, "[0x000C0010] CA initialisation failed")', 'build', [(OUTAGE, False), (OUTAGE, True), (DBF, True)],
  'the CA initialisation failure answers Unavailable instead of Internal')
P('T14', RS, '            Err(fixed(Code::Internal, "[0x000C0001] database unavailable"))\n        }\n    }\n}', '            Err(fixed(Code::Unavailable, "[0x000C0001] database unavailable"))\n        }\n    }\n}', 'build', [(OUTAGE, False), (OUTAGE, True)],
  'the bounded step out of time answers Unavailable')
P('T15', RS, 'let bounded = crate::TICK_CONNECTION.scope(scope.clone(), step);', 'let bounded = step;', 'build', [(OUTAGE, False), (OUTAGE, True), (DBF, True)],
  'the step runs outside the tick scope (a stalled connection is never condemned)')
P('T16', RS, 'let token = format!("{}:{}", server_id, Uuid::new_v4().as_simple());', 'let token = format!("{}:{}", server_id, Uuid::nil().as_simple());', 'build', [(MINT, False), (MINT, True), (DBF, True)],
  'the secret of an issued token is constant (a predictable token)')
P('T17', RS, '(self.client_cert.mode() != crate::client_cert_header::ClientCertMode::Off)', '(self.client_cert.mode() == crate::client_cert_header::ClientCertMode::Off)', 'build', [(CERT, True), (CERT, False), (DBF, True)],
  'client_cert_headers: headers are read in `off` and withheld in observe/enforce')
P('T18', RS, 'let Ok(ca) = self.ca().await else {\n            return cch::CertCheck::new(!enforcing, None);', 'let Ok(ca) = self.ca().await else {\n            return cch::CertCheck::new(true, None);', 'build', [(CERT, False), (CERT, True), (DBF, True)],
  'a CA that cannot be loaded admits in enforce (fail open)')
P('T19', RS, 'Some(0) => error!(?err, "grpc: business database unavailable"),', 'Some(0) => debug!(?err, "grpc: business database unavailable"),', 'build', [(OUTAGE, True), (OUTAGE, False)],
  'the first db() failure of a window is logged at debug')
# ---- structure (text mode: the corpus tests read the sources) ----------------------------------------------------------------
P('S01', RS, 'ensure_ca_credentials failed', 'ensure_ca_credentials failed', 'text', [], 'placeholder')
del PLANTS['S01']
P('N07a', RS, 'Sha256::digest(token.as_bytes()).to_vec()', 'Sha256::digest(token.trim().as_bytes()).to_vec()', 'build', [(MINT, False), (MINT, True)], 'N-07: the token hash trims its input')
P('N07b', SV, 'let token = payload.bootstrap_token.as_str();', 'let token = payload.bootstrap_token.trim();', 'build', [(MINT, False), (MINT, True)], 'N-07b: MintCert trims the presented token before the take')
P('N07c', RS, "token.split_once(':')?", "token.trim().split_once(':')?", 'build', [(MINT, False), (MINT, True)], 'N-07c: the form check trims the token')
P('N07d', RS, 'Sha256::digest(token.as_bytes()).to_vec()', 'Sha256::digest(token.to_lowercase().as_bytes()).to_vec()', 'build', [(MINT, False), (MINT, True)], 'N-07d: the token hash is case-insensitive')
P('N07adb', RS, 'Sha256::digest(token.as_bytes()).to_vec()', 'Sha256::digest(token.trim().as_bytes()).to_vec()', 'build', [(['qa_g1k_a_token_presented_with_whitespace'], True)], 'N-07 again, ONLY the database test of this review runs')
P('N07bdb', SV, 'let token = payload.bootstrap_token.as_str();', 'let token = payload.bootstrap_token.trim();', 'build', [(['qa_g1k_a_token_presented_with_whitespace'], True)], 'N-07b again, ONLY the database test of this review runs')
P('N07e', RS, 'Sha256::digest(token.as_bytes()).to_vec()', 'Sha256::digest(token.as_bytes()).to_vec().into_iter().take(31).collect()', 'build', [(MINT, False), (MINT, True)], 'the hash is truncated to 31 bytes')
EV = ['qa_g1k_a_stalled', 'qa_g1k_a_failed_give_back']
P('E01', RS, 'the connection is replaced"', 'the connection is replaced."', 'build', [(EV, False)], 'a dot at the end of the bounded-step ERROR message')
P('E02', RS, 'error!(\n                    bound = ?limit,', 'error!(\n                    target: "vezha_backend::grpc_modes",\n                    bound = ?limit,', 'build', [(EV, False)], 'the bounded-step ERROR retargeted to the root target')
P('E03', RS, 'warn!(\n                server_id = %session.server_id,', 'error!(\n                server_id = %session.server_id,', 'build', [(EV, False)], 'the give-back warning raised to error')
P('E04', RS, '                code = ?err.code(),\n', '', 'build', [(EV, False)], 'the code field dropped from the give-back warning')
P('E05', RS, 'it stays spent",', 'it stays spent ",', 'build', [(EV, False)], 'a trailing space in the give-back message')
P('S02', RS, '    pub(super) fn spent(&mut self) {', '    pub fn spent(&mut self) {', 'build', [(CORPUS, False)], 'TakenToken::spent widened to pub')
P('S03', RS, 'pub(super) struct TakenToken {', 'pub(crate) struct TakenToken {', 'build', [(CORPUS, False)], 'TakenToken widened to pub(crate): the security-sensitive token guard reachable crate-wide')
P('S04', RS, '    pub(super) token: String,\n    pub(super) session: Option<BootstrapSession>,', '    pub(crate) token: String,\n    pub(super) session: Option<BootstrapSession>,', 'build', [(CORPUS, False)], 'TakenToken.token widened to pub(crate)')
P('S05', RS, 'pub(super) fn bootstrap_token_hash(token: &str) -> Vec<u8> {', 'pub(crate) fn bootstrap_token_hash(token: &str) -> Vec<u8> {', 'build', [(CORPUS, False)], 'the hash function reachable crate-wide')
P('S06', RS, 'fn bootstrap_token_server(token: &str) -> Option<Uuid> {', 'pub(super) fn bootstrap_token_server(token: &str) -> Option<Uuid> {', 'build', [(CORPUS, False)], 'a private helper widened to pub(super)')
P('S07', RS, 'grpc: business database unavailable", ', 'grpc: business database unavailable", ', 'text', [], 'placeholder')
del PLANTS['S07']
P('S08', RS, 'Some(0) => error!(?err, "grpc: business database unavailable"),', 'Some(0) => error!(target: "vezha_backend::grpc_modes", ?err, "grpc: business database unavailable"),', 'build', [(['qa_g1b_target_tests', 'qa_g1c', 'db_outage_tests', 'pool_cooldown_tests'], False), (['db_outage_tests', 'pool_cooldown_tests'], True)],
  'the db() event retargeted to the root target (the G1b pin: a moved event must not carry the root target)')
P('S09', ROOT, 'pub(crate) fn emit_root_target_probe(marker: Uuid) {\n    warn!(%marker, "grpc root target probe");', 'pub(crate) fn emit_root_target_probe(marker: Uuid) {\n    warn!(target: "vezha_backend::grpc_modes::runtime_state", %marker, "grpc root target probe");', 'build', [(['qa_g1b_target_tests'], False)],
  'the root seam no longer has the root target (the pin must see that the seam is not the root)')
P('S10', RS, 'enum TokenFate {\n    /// The failure is the database', 'enum TokenFate {\n    /// The failure is the database', 'text', [], 'placeholder')
del PLANTS['S10']
P('S11', AH, '    pub(super) next_generation: AtomicU64,\n    pub(super) latest_telemetry: RwLock<HashMap<Uuid, grpc::TelemetrySample>>,', '    pub(super) latest_telemetry: RwLock<HashMap<Uuid, grpc::TelemetrySample>>,\n    pub(super) next_generation: AtomicU64,', 'build', [(CORPUS, False)],
  'two fields of AgentHub swapped (a real compile: the struct literal names them, so only the order test sees it)')
P('S12', HT, '    async fn close_stalled_tunnel(', '    pub(super) async fn close_stalled_tunnel(', 'build', [(CORPUS, False)], 'close_stalled_tunnel widened back to pub(super)')
P('S13', ROOT, 'use eviction::*;', 'pub(crate) use eviction::*;', 'build', [(CORPUS, False)], 'a root glob widened (eviction)')
P('S14', ROOT, 'pub(crate) use agent_hub::*;', 'pub use agent_hub::*;', 'build', [(CORPUS, False)], 'the agent_hub glob widened to pub')
P('S15', AH, 'pub(super) struct RemoteOnDemand {', 'pub(crate) struct RemoteOnDemand {', 'build', [(CORPUS, False)], 'RemoteOnDemand widened to pub(crate)')
P('S16', ROOT, '#[cfg(test)]\nmod ip_resolution_tests;', 'mod ip_resolution_tests;', 'build', [(CORPUS, False)], 'a test module of the root declared without cfg(test)')
P('S17', ROOT, '        WORK.with(|w| std::mem::take(&mut *w.borrow_mut()))\n    }\n}\n', '        WORK.with(|w| std::mem::take(&mut *w.borrow_mut()))\n    }\n}\n\npub(crate) fn planted_below_the_test_modules() -> u8 {\n    1\n}\n', 'build', [(CORPUS, False)],
  'a production fn at the very end of the root, below every test module')
P('S18', ROOT, '        WORK.with(|w| std::mem::take(&mut *w.borrow_mut()))\n    }\n}\n', '        WORK.with(|w| std::mem::take(&mut *w.borrow_mut()))\n    }\n}\n\nfn planted_event() {\n    error!("planted in the root");\n}\n', 'build', [(CORPUS, False)],
  'a production error! event in the root, below every test module (the root must make no event)')
P('S19', ROOT, '#[cfg(test)]\npub(crate) fn emit_root_target_probe', 'pub(crate) fn emit_root_target_probe', 'build', [(CORPUS, False)],
  'the root seam compiled in production (cfg(test) dropped): a production event in the root')
P('S20', ROOT, 'mod runtime_state;\n', 'mod runtime_state;\nmod runtime_state;\n', 'build', [(CORPUS, False)], 'a duplicated mod line (the root declarations)')
P('S21', RS, 'pub(super) enum TokenFate {', 'pub(super) enum TokenFate {\n    /// planted\n    Planted,', 'build', [(CORPUS, False)], 'a variant added to the token fate enum')
# Redis census: both adapter crates' tests read the backend sources
P('R01', AH, 'use super::*;\n', 'use super::*;\n\nconst PLANTED_KEY: &str = "vezha:planted:key";\n', 'text', [], 'a Redis key literal in agent_hub.rs')
P('R02', RS, 'use super::*;\n', 'use super::*;\n\nfn planted_redis() { let _client: Option<redis::Client> = None; }\n', 'text', [], 'a redis:: client handle in runtime_state.rs')
P('R03', AH, 'use super::*;\n', 'use super::*;\n\nstruct PlantedHolder { cache: crate::SharedCache }\n', 'text', [], 'a new SharedCache holder (agent_hub.rs): the census holder list must name it')
P('R04', RS, 'use super::*;\n', 'use super::*;\n\nstruct PlantedBus { bus: Option<crate::SharedBus> }\n', 'build', [(['bus_composition_tests'], False)], 'a SharedBus holder in runtime_state.rs (NATS census)')

P('R05', RS, 'use super::*;\n', 'use super::*;\n\nfn planted_nats() { let _client: Option<async_nats::Client> = None; }\n', 'build', [(['nats', 'bus_composition', 'qa_g1', 'source_corpus', 'upstream_text_guard'], False)], 'an async_nats client handle named in runtime_state.rs')
P('R06', AH, 'use super::*;\n', 'use super::*;\n\nfn planted_nats() { let _client: Option<async_nats::Client> = None; }\n', 'build', [(['nats', 'bus_composition', 'qa_g1', 'source_corpus', 'upstream_text_guard'], False)], 'an async_nats client handle named in agent_hub.rs')

P('A01', RS, 'use super::*;\n', 'use super::*;\n\nimpl GrpcRuntimeState {}\n', 'build', [(CORPUS, False)], 'a second, empty `impl GrpcRuntimeState {}` block (an anchor duplicated in code)')
P('A02', AH, 'use super::*;\n', 'use super::*;\n\n#[cfg(test)]\nimpl TunnelGate {}\n', 'build', [(CORPUS, False)], 'a second, empty `impl TunnelGate {}` block (an anchor duplicated in code)')
P('A03', RS, 'use super::*;\n', 'use super::*;\n\nimpl Clone for TokenFate {\n    fn clone(&self) -> Self {\n        match self {\n            TokenFate::Restored => TokenFate::Restored,\n            TokenFate::Spent => TokenFate::Spent,\n        }\n    }\n}\n', 'build', [(CORPUS, False)], 'an impl of Clone for TokenFate added (a trait impl of a moved type)')

WC = ['qa_the_moved_runtime_state_events_keep_their_whole_call']
P('W01', RS, '"client certificate: revocation lookup failed"', '"client certificate: revocation lookup failed."', 'build', [(WC, False)], 'a dot at the end of the revocation-lookup ERROR (no runtime test reads this event)')
P('W02', RS, 'debug!(\n                    bound = ?limit,', 'info!(\n                    bound = ?limit,', 'build', [(WC, False)], 'the bounded-step DEBUG raised to INFO (a level change no capture at WARN can see)')
P('W03', RS, '"ensure_ca_credentials failed"', '"ensure_ca_credentials  failed"', 'build', [(WC, False)], 'a double space in the CA ERROR message')
P('W04', RS, 'error!(%server_id, error = %crate::error_chain(&err), "client certificate: revocation lookup failed");', 'error!(error = %crate::error_chain(&err), "client certificate: revocation lookup failed");', 'build', [(WC, False)], 'the server_id field dropped from the revocation-lookup ERROR')

CENSUS = ('adapters', True)


def sh(cmd, cwd=None, env=None, timeout=3600):
    e = dict(os.environ)
    if env:
        e.update(env)
    p = subprocess.run(cmd, shell=True, cwd=cwd, env=e, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout + p.stderr


def restore(files):
    for f in files:
        subprocess.run(['cp', os.path.join(SNAP, f), os.path.join(TREE, f)], check=True)


EXE = None


def build():
    global EXE
    rc, out = sh('cd %s/rust-backend && cargo test -p vezha-backend --bin vezha-backend --locked --offline --no-run 2>&1' % TREE,
                 env={'CARGO_TARGET_DIR': '/target/r8g1kq-p', 'CARGO_HOME': '/cargo-home', 'CARGO_NET_OFFLINE': 'true'})
    m = re.search(r'Executable unittests src/main.rs \((.*?)\)', out)
    if rc == 0 and m:
        EXE = m.group(1)
    return rc, out


def run_tests(filters, db):
    args = ' '.join(filters)
    env = {'CARGO_TARGET_DIR': '/target/r8g1kq-p', 'CARGO_HOME': '/cargo-home'}
    if db:
        env.update({'VEZHA_TEST_DATABASE_URL': 'postgres://postgres@r8g1kq-pg:5432/postgres', 'VEZHA_TEST_DATABASE_ALLOW_REMOTE': '1'})
    flags = '--ignored --test-threads 8 --skip real_keycloak --skip real_redis --skip real_nats --skip mail_e2e' if db else '--test-threads 8'
    rc, out = sh('cd %s/rust-backend && %s %s %s 2>&1' % (TREE, EXE, flags, args), env=env, timeout=3000)
    failed = re.findall(r'^test (\S+) \.\.\. FAILED', out, re.M)
    m = re.search(r'test result: \w+\. (\d+) passed; (\d+) failed', out)
    return rc, failed, (m.groups() if m else None), out


def census():
    out_all = []
    failed = []
    for crate in ('vezha-adapter-redis', 'vezha-adapter-nats'):
        rc, out = sh('cd %s/rust-backend && cargo test -p %s --locked --offline 2>&1' % (TREE, crate),
                     env={'CARGO_TARGET_DIR': '/target/r8g1kq-p', 'CARGO_HOME': '/cargo-home', 'CARGO_NET_OFFLINE': 'true'}, timeout=2400)
        failed += [crate + ':' + x for x in re.findall(r'^test (\S+) \.\.\. FAILED', out, re.M)]
        if rc != 0 and not re.findall(r'^test (\S+) \.\.\. FAILED', out, re.M):
            failed.append(crate + ':rc=%d' % rc)
        out_all.append(out)
    return failed, '\n'.join(out_all)


def main():
    ids = sys.argv[1:]
    if ids == ['all']:
        ids = sorted(PLANTS)
    touched = set(v[0] for v in PLANTS.values())
    restore(touched)
    rc, out = build()
    print('baseline build rc=%s exe=%s' % (rc, EXE), flush=True)
    if rc != 0:
        print(out[-2000:])
        return
    for pid in ids:
        f, old, new, count, mode, runs, note = PLANTS[pid]
        restore(touched)
        path = os.path.join(TREE, f)
        text = open(path, encoding='utf-8', newline='').read()
        n = text.count(old)
        if n != count:
            print('%s REFUSED: %d occurrences of the plant text (wanted %d)' % (pid, n, count), flush=True)
            continue
        open(path, 'w', encoding='utf-8', newline='').write(text.replace(old, new))
        t0 = time.time()
        res = []
        killed_by = []
        compile_kill = False
        if mode == 'build':
            rc, out = build()
            if rc != 0:
                compile_kill = True
                errs = re.findall(r'^error(?:\[E\d+\])?: .*', out, re.M)[:3]
                res.append('COMPILE ERROR: %s' % ' | '.join(errs))
                killed_by.append('compiler')
        if not compile_kill:
            if pid.startswith('R'):
                failed, out = census()
                res.append('census failures: %s' % failed[:8])
                killed_by += failed
                rca, outa = sh('cd %s && bash scripts/ci/arch-gate.sh 2>&1 | tail -8' % TREE, env={'CARGO_TARGET_DIR': '/target/r8g1kq-gates', 'CARGO_HOME': '/cargo-home', 'CARGO_NET_OFFLINE': 'true'})
                res.append('arch gate rc=%s: %s' % (rca, ' | '.join(l.strip() for l in outa.splitlines() if 'FAIL' in l or l.strip().startswith('+') or 'OK' in l)[:260]))
                if rca != 0:
                    killed_by.append('arch-gate')
            for filters, db in runs:
                rc, failed, summ, out = run_tests(filters, db)
                res.append('%s %s -> rc=%s passed/failed=%s failed=%s' % ('db' if db else 'plain', ' '.join(filters)[:60], rc, summ, failed[:6]))
                killed_by += failed
                if failed:
                    break
        verdict = 'KILLED' if killed_by else 'SURVIVED'
        print('%s %s (%s, %ds): %s' % (pid, verdict, note, time.time() - t0, '; '.join(sorted(set(killed_by))[:8])), flush=True)
        for r in res:
            print('      ' + r[:400], flush=True)
        restore(touched)
    # final: everything restored
    restore(touched)
    print('DONE', flush=True)


main()
