// The SHIM of the QA differential of the tunnels (VEZHA-36 O5c QA): the only text that differs between the tree of before O5c and the tree
// after. The tree before has the old shim (`qa_o5c_diff_shim_old.inc.txt`, in the QA record) in its place: there the session functions take
// the hub and the bus, and there is no gateway.

/// The agent gateway of a rig (the tree after); the tree before has no gateway.
type Gw = Arc<dyn vezha_application::AgentGateway>;

fn make_gw(hub: &Arc<AgentHub>, nats: &Option<crate::SharedBus>) -> Gw {
    crate::app_state::test_gateway(hub, nats.clone())
}

/// What the routes of the rigs need.
#[derive(Clone)]
struct RigState {
    hub: Arc<AgentHub>,
    server: Uuid,
    nats: Option<crate::SharedBus>,
    gw: Gw,
    ended: Arc<AtomicUsize>,
}

async fn session_terminal(state: RigState, socket: WebSocket, audit: &mut crate::TerminalAuditCtx) {
    crate::run_terminal_session_with_audit(state.gw, state.server, socket, audit).await;
}

async fn session_vnc(state: RigState, socket: WebSocket) {
    crate::run_tunnel_session(
        state.gw,
        state.server,
        socket,
        vezha_application::TunnelKind::Vnc,
    )
    .await;
}

async fn session_docker(state: RigState, socket: WebSocket) {
    crate::run_docker_exec_session(state.gw, state.server, "c0ffee".to_string(), socket).await;
}

/// What the dashboard counts (terminals, vnc, docker exec) for every server of this node.
async fn dashboard_counts(state: &RigState) -> (i64, i64, i64) {
    let counts = state.gw.live_session_counts(None).await;
    (counts.terminals, counts.vnc, counts.docker_exec)
}
