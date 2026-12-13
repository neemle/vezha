//! The driver of the Windows RDP bridge simulator (`--rdp-sim`, VEZHA-26 R3).
//!
//! It plays the part of the agent's VNC manager on the agent stream: a `VNC_START` command opens a
//! session (answered with `VncAction::Started`, as the real agent does), each `VncData` input of
//! the viewer is handed to a [`SimSession`] (the protocol itself, `rdp_inband.rs`), its actions
//! are sent back as `VncData` frames, and a `VNC_STOP` ends the session. What arrives from the
//! viewer is appended to a JSON-lines file (`--rdp-log`), one object per message, so a browser
//! test can assert what the viewer really sent (the `rdp_login` with its size, the `resize`
//! messages, microphone packets). The password is never written, only its SHA-256 and length.
//!
//! The test steers a live session through the process's standard input (`SimSession::on_command`):
//! `end`, `error <text>`, `audio <ms>`, `mic-open`, `frame <w> <h>`, `raw <hex>`, ...

use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::frame_cadence::{FrameCadence, POLL_EVERY};
use crate::proto::{
    AgentToServer, CommandType, ServerToAgent, VncAction, VncData, agent_to_server, server_to_agent,
};
use crate::rdp_inband::{Action, DEFAULT_FPS, SimSession};

/// The agent's session loop ticks every 20 ms (`rdp.rs`): the frame rate limiter runs on it.
const SESSION_TICK: Duration = Duration::from_millis(20);

enum Msg {
    Input(Vec<u8>),
    Command(String),
    Stop,
}

/// What kind of Windows agent the simulator plays (VEZHA-26 E-VIEW). The default is the bridge
/// agent as a SERVICE (session 0): silent until the login, answers the viewer's capability probe
/// with `capture: none`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SimOptions {
    /// An agent from before the bridge: raw frames, `rdp_login` ignored, no status, no hello.
    pub legacy: bool,
    /// A bridge agent in a user session: raw capture frames until a login; the hello says
    /// `capture: legacy`.
    pub interactive: bool,
    /// A bridge agent from before the hello: it never answers the viewer's probe.
    pub no_hello: bool,
    /// The capture frames are black (a locked console).
    pub black: bool,
    /// An agent from before VEZHA-26 E-VIEW-2: the capture loop a sign-in stopped never comes
    /// back when the bridge ends (QA F3).
    pub no_resume: bool,
    /// The desktop never changes: the capture loop sends its first frame and then only the 5 s
    /// keep-frame, as the real loop does on a still screen (QA F-QA-4). Without it a frame goes out
    /// every 500 ms for ever, which no real desktop does for long.
    pub static_desktop: bool,
}

pub struct Sim {
    opts: SimOptions,
    tx: mpsc::Sender<AgentToServer>,
    log: Option<Mutex<std::fs::File>>,
    started: Instant,
    sessions: Mutex<HashMap<String, mpsc::UnboundedSender<Msg>>>,
}

impl Sim {
    /// `opts`: the kind of agent every session plays. `log`: the JSON-lines file of what the
    /// viewer sent (created or appended to).
    pub fn new(
        opts: SimOptions,
        tx: mpsc::Sender<AgentToServer>,
        log: Option<&Path>,
    ) -> std::io::Result<Arc<Self>> {
        let log = match log {
            Some(path) => Some(Mutex::new(
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)?,
            )),
            None => None,
        };
        Ok(Arc::new(Self {
            opts,
            tx,
            log,
            started: Instant::now(),
            sessions: Mutex::new(HashMap::new()),
        }))
    }

    fn record(&self, sid: &str, mut rec: Value) {
        let Some(file) = &self.log else { return };
        rec["t_ms"] = json!(self.started.elapsed().as_millis() as u64);
        rec["session"] = json!(sid);
        if let Ok(mut f) = file.lock() {
            let _ = writeln!(f, "{rec}");
            let _ = f.flush();
        }
    }

    /// One message the backend sent down the agent stream.
    pub async fn on_server_message(self: &Arc<Self>, msg: ServerToAgent) {
        match msg.payload {
            Some(server_to_agent::Payload::Command(cmd)) => {
                let Some(sid) = cmd.params.get("session_id").cloned() else {
                    return;
                };
                if cmd.command_type == CommandType::VncStart as i32 {
                    let fps = cmd
                        .params
                        .get("fps")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(DEFAULT_FPS);
                    self.start_session(sid, fps).await;
                } else if cmd.command_type == CommandType::VncStop as i32 {
                    self.send_to(&sid, Msg::Stop);
                }
            }
            Some(server_to_agent::Payload::VncData(vd)) => {
                // the viewer's input (action INPUT); anything else is not for the agent
                if vd.action == VncAction::Input as i32 {
                    self.send_to(&vd.session_id, Msg::Input(vd.data));
                }
            }
            _ => {}
        }
    }

    fn send_to(&self, sid: &str, msg: Msg) {
        let tx = self.sessions.lock().ok().and_then(|m| m.get(sid).cloned());
        if let Some(tx) = tx {
            let _ = tx.send(msg);
        }
    }

    /// A line of the test's standard input, for every live session.
    pub fn command_all(&self, line: &str) {
        if let Ok(map) = self.sessions.lock() {
            for tx in map.values() {
                let _ = tx.send(Msg::Command(line.to_owned()));
            }
        }
    }

    async fn start_session(self: &Arc<Self>, sid: String, fps: u32) {
        let (tx, rx) = mpsc::unbounded_channel();
        if let Ok(mut map) = self.sessions.lock() {
            // a second start of the same id replaces the first (the real agent does)
            if let Some(old) = map.insert(sid.clone(), tx) {
                let _ = old.send(Msg::Stop);
            }
        }
        self.record(&sid, json!({"kind": "vnc_start", "legacy": self.opts.legacy, "interactive": self.opts.interactive}));
        self.send(&sid, Vec::new(), VncAction::Started).await;
        let me = self.clone();
        tokio::spawn(async move { me.run_session(sid, rx, fps).await });
    }

    async fn send(&self, sid: &str, data: Vec<u8>, action: VncAction) -> bool {
        self.tx
            .send(AgentToServer {
                payload: Some(agent_to_server::Payload::VncData(VncData {
                    session_id: sid.to_owned(),
                    data,
                    action: action.into(),
                })),
            })
            .await
            .is_ok()
    }

    /// Execute the actions in order; `false` when the session is over.
    async fn exec(&self, sid: &str, actions: Vec<Action>) -> bool {
        for action in actions {
            match action {
                Action::Send(bytes) => {
                    if !self.send(sid, bytes, VncAction::Frame).await {
                        return false;
                    }
                }
                Action::Sleep(d) => tokio::time::sleep(d).await,
                Action::Stop => {
                    self.record(sid, json!({"kind": "agent_stopped"}));
                    let _ = self.send(sid, Vec::new(), VncAction::Stopped).await;
                    return false;
                }
            }
        }
        true
    }

    async fn run_session(
        self: Arc<Self>,
        sid: String,
        mut rx: mpsc::UnboundedReceiver<Msg>,
        fps: u32,
    ) {
        let mut session = SimSession::new(self.opts.legacy)
            .with_interactive(self.opts.interactive)
            .with_hello(!self.opts.no_hello)
            .with_black(self.opts.black)
            .with_resume(!self.opts.no_resume)
            .with_fps(fps);
        let mut tick = tokio::time::interval(SESSION_TICK);
        let mut legacy_tick = tokio::time::interval(POLL_EVERY);
        // `tokio::time::Instant`, so a test with paused time drives the cadence deterministically
        let began = tokio::time::Instant::now();
        let mut cadence = FrameCadence::new(self.opts.static_desktop);
        loop {
            tokio::select! {
                msg = rx.recv() => match msg {
                    None | Some(Msg::Stop) => {
                        self.record(&sid, json!({"kind": "vnc_stop"}));
                        break;
                    }
                    Some(Msg::Input(data)) => {
                        let (actions, rec) = session.on_input(&data);
                        if rec["kind"] == "rdp_login" {
                            // an accepted login stops the capture loop (and a bridge that fails at
                            // once starts a new one in the same step): the next loop starts afresh
                            cadence.stopped();
                        }
                        self.record(&sid, rec);
                        if !self.exec(&sid, actions).await {
                            break;
                        }
                    }
                    Some(Msg::Command(line)) => {
                        self.record(&sid, json!({"kind": "command", "line": line}));
                        if !self.exec(&sid, session.on_command(&line)).await {
                            break;
                        }
                    }
                },
                _ = tick.tick() => {
                    // the agent's own 20 ms loop: a repaint that input made dirty leaves here
                    let actions = session.on_tick(self.started.elapsed());
                    if !self.exec(&sid, actions).await {
                        break;
                    }
                }
                _ = legacy_tick.tick() => {
                    if session.captures() && cadence.due(began.elapsed()) {
                        let frame = session.legacy_frame();
                        if !self.send(&sid, frame, VncAction::Frame).await {
                            break;
                        }
                    }
                }
            }
        }
        // only our own entry goes: a restart of the same id owns a newer one, whose receiver lives
        drop(rx);
        let Ok(mut map) = self.sessions.lock() else {
            return;
        };
        if map.get(&sid).is_some_and(|tx| tx.is_closed()) {
            map.remove(&sid);
        }
    }
}

#[cfg(test)]
mod cadence_tests;
