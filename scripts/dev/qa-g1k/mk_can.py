import re
src = open('/s/tools/qa-g1j/canaries_j.py').read()
start = src.index('CAN = [')
end = src.index('# whitespace-only')
RS='grpc_modes/runtime_state.rs'; AH='grpc_modes/agent_hub.rs'
can = [
 ('K01',RS,'const BOOTSTRAP_TOKEN_TTL_MINUTES: i32 = 30;','const BOOTSTRAP_TOKEN_TTL_MINUTES: i32 = 31;','TTL 30 -> 31 (one numeral)'),
 ('K02',RS,"token.split_once(':')?","token.split_once(';')?",'the separator of bootstrap_token_server'),
 ('K03',RS,'WHERE token_hash = $1 AND server_id = $2 AND expires_at > now() \\\n','WHERE token_hash = $1 AND server_id = $2 AND expires_at >= now() \\\n','> to >= in the take (consume): an expired-at-now token accepted'),
 ('K04',RS,'SELECT $1, $2, $3::timestamptz WHERE $3::timestamptz > now() \\\n','SELECT $1, $2, $3::timestamptz WHERE $3::timestamptz >= now() \\\n','> to >= in the put-back'),
 ('K05',RS,'ON CONFLICT (token_hash) DO NOTHING','ON CONFLICT (token_hash) DO NOTHINH','a letter of the conflict clause of the put-back'),
 ('K06',RS,'.filter(|_| self.on_drop)','.filter(|_| !self.on_drop)','the drop guard of TakenToken inverted (one char)'),
 ('K07',RS,'self.on_drop = false;','self.on_drop = fals;','secret_may_be_stored does not clear on_drop (a letter)'),
 ('K08',RS,'if let Some(session) = self.session.take() {','if let Some(sessions) = self.session.take() {','a letter in give_back'),
 ('K09',RS,'if asked != 0 && pool.mark_stalled(asked) {','if asked != 1 && pool.mark_stalled(asked) {','!= 0 to != 1 in within_db_bound_on'),
 ('K10',RS,'cch::CertCheck::new(!(enforcing && !outcome.is_ok()), serial_hex)','cch::CertCheck::new(!(enforcing && outcome.is_ok()), serial_hex)','one ! removed in client_cert_admits (verdict inverted)'),
 ('K11',RS,'StdDuration::from_secs(15);','StdDuration::from_secs(16);','the production enrolment bound 15 -> 16'),
 ('K12',RS,'Some(0) => error!(?err, "grpc: business database unavailable"),','Some(0) => error!(?err, "grpc: business database unavailable!"),','a character in the message of the db() event'),
 ('K13',RS,'#[derive(Clone)]\npub struct GrpcRuntimeState {','#[derive(clone)]\npub struct GrpcRuntimeState {','derive(Clone) -> derive(clone) on GrpcRuntimeState'),
 ('K14',RS,'    pub agent_hub: Arc<AgentHub>,','    pub(super) agent_hub: Arc<AgentHub>,','the one pub field of GrpcRuntimeState narrowed (a visibility change)'),
 ('K15',RS,'    ca: Arc<tokio::sync::OnceCell<Arc<crate::ca::CaMaterial>>>,','    pub(super) ca: Arc<tokio::sync::OnceCell<Arc<crate::ca::CaMaterial>>>,','the private ca field widened'),
 ('K16',RS,'    pub(super) state: GrpcRuntimeState,\n    pub(super) token: String,','    pub(super) token: String,\n    pub(super) state: GrpcRuntimeState,','TakenToken: two fields swapped (ORDER)'),
 ('K17',AH,'    pub(super) connections: RwLock<HashMap<Uuid, Registration>>,\n','','a whole AgentHub field deleted (connections)'),
 ('K18',AH,'    pub(super) next_generation: AtomicU64,\n    pub(super) latest_telemetry: RwLock<HashMap<Uuid, grpc::TelemetrySample>>,','    pub(super) latest_telemetry: RwLock<HashMap<Uuid, grpc::TelemetrySample>>,\n    pub(super) next_generation: AtomicU64,','AgentHub: two adjacent fields swapped (ORDER matters for init and drop order)'),
 ('K19',AH,'    pub(super) store_gate: Mutex<Option<Arc<tokio::sync::Notify>>>,','    pub(super) store_gate: Mutex<Option<Arc<tokio::sync::Notifyy>>>,','a letter in a field type'),
 ('K20',AH,'    #[cfg(test)]\n    pub(super) stream_cleanups: AtomicU64,','    #[cfg(tes)]\n    pub(super) stream_cleanups: AtomicU64,','a letter in a cfg attribute of a field'),
 ('K21',AH,'#[derive(Debug, Clone, Copy, PartialEq, Eq)]\npub(crate) enum TunnelStep','#[derive(Debug, Clone, Copy, PartialEq, Ed)]\npub(crate) enum TunnelStep','a derive of TunnelStep'),
 ('K22',AH,'#[derive(Clone, Default)]\npub(super) struct RemoteOnDemand','#[derive(Clone, Defaul)]\npub(super) struct RemoteOnDemand','a derive of RemoteOnDemand'),
 ('K23',AH,'self.release.notify_one();','self.release.notify_onw();','a letter in TunnelGate::release'),
 ('K24',AH,'/// The ids of the entries of `remote_sessions`.','/// The id of the entries of `remote_sessions`.','a letter in a field doc comment'),
 ('K25',AH,'/// Per-server viewer counts for on-demand collection features.','/// Per-server viewer count for on-demand collection features.','a letter in another field doc comment'),
 ('K26',AH,'#[cfg(test)]\n#[derive(Default)]\npub(crate) struct TunnelGate','#[cfg(not(test))]\n#[derive(Default)]\npub(crate) struct TunnelGate','a cfg attribute of TunnelGate'),
]
lines = ['CAN = [']
for c in can:
    lines.append('    ' + repr(c) + ',')
lines.append(']\n')
new_can = '\n'.join(lines)
src = src[:start] + new_can + src[end:]
src = src.replace("BEFORE = '/t/main/rust-backend/crates/vezha-backend/src'", "BEFORE = '/t/before/rust-backend/crates/vezha-backend/src'")
src = src.replace("TIP = '/t/tip/rust-backend/crates/vezha-backend/src'", "TIP = '/t/dev/rust-backend/crates/vezha-backend/src'")
src = src.replace("WORK = '/w/canJ'", "WORK = '/w/canK'").replace("MR = '/s/move-region.py'", "MR = '/s/tools/move-region.py'").replace("QP = '/s/qa_purity.py'", "QP = '/s/tools/qa-g1h/qa_purity.py'")
src = src.replace("r[0].startswith('C')", "r[0].startswith('K')")
ws_start = src.index('WS = [')
ws_end = src.index(']\n', ws_start)+2
src = src[:ws_start] + "WS = [\n    ('W01', 'grpc_modes/runtime_state.rs', 'Sha256::digest(token.as_bytes()).to_vec()', 'Sha256::digest( token.as_bytes() ).to_vec()', 'extra spaces between tokens (must be equal)'),\n]\n" + src[ws_end:]
open('/s/mine/canaries_k.py','w').write(src)
print(src.count("'K"))
