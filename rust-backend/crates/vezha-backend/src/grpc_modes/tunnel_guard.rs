use super::*;

/// What a tunnel delivery keeps of an entry once the registry lock is released (VEZHA-241): the
/// sender, the identity of the entry, and what the hub needs to close it when its consumer
/// stalls.
pub(super) struct TunnelHandle {
    pub(super) session_id: String,
    pub(super) tx: mpsc::Sender<Vec<u8>>,
    /// The entry's flag: told apart from another entry under the same session id by
    /// [`Arc::ptr_eq`], and set when the hub closes the tunnel.
    pub(super) own: Arc<AtomicBool>,
    pub(super) stall: Arc<StallSignal>,
    pub(super) generation: StreamGeneration,
    pub(super) stop_cmd: Option<i32>,
    /// The free slots of the channel when the handle was taken (what a companion is judged by).
    pub(super) free: usize,
}

impl TunnelHandle {
    pub(super) fn of(session_id: &str, tunnel: &TunnelEntry) -> Self {
        Self {
            session_id: session_id.to_string(),
            tx: tunnel.tx.clone(),
            own: tunnel.stream_ended.clone(),
            stall: tunnel.stall.clone(),
            generation: tunnel.generation,
            stop_cmd: tunnel.stop_cmd,
            free: tunnel.tx.capacity(),
        }
    }
}

/// RAII handle returned by `AgentHub::register_tunnel_guarded`. Dropping
/// the guard removes the session entry from `tunnel_senders` regardless
/// of whether the surrounding task ended cleanly or unwound from a
/// panic.
///
/// We try `try_write` first because the lock is uncontested ~always at
/// session-end (only the relay's own task holds it briefly to read).
/// If it is contested we fall back to `tokio::spawn` — but only when a
/// runtime handle is available; if Drop runs without one (e.g. shutdown
/// teardown) we accept the rare leak rather than panic.
pub struct TunnelGuard {
    pub(super) senders: Arc<RwLock<HashMap<String, TunnelEntry>>>,
    pub(super) session_id: String,
    pub(super) stream_ended: Arc<AtomicBool>,
    pub(super) stall: Arc<StallSignal>,
    /// The server the tunnel was opened for.
    pub(super) server_id: Uuid,
    /// The generation of the stream the tunnel was recorded on (`None`: no stream was
    /// registered, nothing was recorded).
    pub(super) generation: Option<StreamGeneration>,
    /// The cell of the entry's echo mode (VEZHA-205): the relay's audit parser reads it.
    pub(super) input_mode: Arc<AtomicU8>,
}

// The flags below are read by the tests of the hub through these methods; the production reader of a local tunnel is `local_tunnel` (VEZHA-36
// O5c), which keeps the `Arc`s of the entry's flags itself (the guard goes with the close, the flags must outlive it).
impl TunnelGuard {
    /// The echo mode of the session's PTY as the agent last reported it
    /// ([`AgentHub::note_input_mode`]); the audit parser of the relay reads it. Nothing else
    /// writes it: not the browser's frames, not a stream that does not own the session.
    #[cfg(test)]
    pub(crate) fn input_mode(&self) -> Arc<AtomicU8> {
        self.input_mode.clone()
    }

    /// True when the hub closed this tunnel because the agent stream that owned it ended,
    /// or because no stream was registered when it was opened (VEZHA-199), or because its
    /// consumer stayed stalled for the whole bound (VEZHA-241: the hub then queued the stop of
    /// the session itself, [`AgentHub::close_stalled_tunnel`]). The relay then
    /// sends no stop command: the agent stopped its sessions with the stream (and a stop
    /// goes to whichever stream is registered NOW, which never ran the session).
    /// Read it after the relay loop has ended: the hub sets the flag before it drops the
    /// sender that ends the loop.
    #[cfg(test)]
    pub fn agent_stream_ended(&self) -> bool {
        self.stream_ended.load(Ordering::SeqCst)
    }

    /// True when the hub closed this tunnel because its consumer stopped reading (VEZHA-241):
    /// the output still queued for it was not taken and will not be, and the browser has to be
    /// told ([`TunnelGuard::stalled`] wakes the relay that is stuck sending to it).
    #[cfg(test)]
    pub fn closed_for_stall(&self) -> bool {
        self.stall.closed.load(Ordering::SeqCst)
    }

    // (`agent_ended_session`, true when the AGENT reported the session over, VEZHA-147, is the `session_over` flag of the entry's `StallSignal`: the
    // tunnel of the local link reads it from there, `local_tunnel::Shared::end_of_agent_side`)

    /// Resolves when the hub closes this tunnel because its consumer stopped reading
    /// (VEZHA-241), at once if it already has, and on EVERY later call: the flag the hub sets BEFORE
    /// it signals is read first (VEZHA-36 O5c, the O5a QA's F-2: the `Notify` permit alone is spent
    /// by the first call that completes and a second would wait for ever; the port's
    /// `TunnelWatch::stalled` is level-triggered). The relay races its `socket.send` against this: a
    /// send to a browser whose window is closed would otherwise never end, and the socket would
    /// linger until the browser read again.
    #[cfg(test)]
    pub async fn stalled(&self) {
        loop {
            if self.stall.closed.load(Ordering::SeqCst) {
                return;
            }
            self.stall.wake.notified().await;
        }
    }

    /// TEST ONLY: the generation of the agent stream this tunnel was recorded on, `None` when
    /// no stream was registered for the server at the time (the tunnel was not recorded).
    #[cfg(test)]
    pub fn generation(&self) -> Option<StreamGeneration> {
        self.generation
    }
}

/// Removes `session_id` from the registry only when the entry is the one the guard that
/// calls this registered (VEZHA-199 QA): a session id registered AGAIN replaced the entry,
/// and the older guard's drop must not remove the newer registration. (The ids are fresh
/// v4 UUIDs of the server, so this does not happen in production; the check costs one
/// pointer comparison.)
fn remove_own_entry(
    tunnels: &mut HashMap<String, TunnelEntry>,
    session_id: &str,
    own: &Arc<AtomicBool>,
) {
    if tunnels
        .get(session_id)
        .is_some_and(|entry| Arc::ptr_eq(&entry.stream_ended, own))
    {
        tunnels.remove(session_id);
    }
}

impl Drop for TunnelGuard {
    fn drop(&mut self) {
        // Fast path: synchronous `try_write` succeeds when nothing else
        // is holding the lock, which is the common case at session end.
        if let Ok(mut g) = self.senders.try_write() {
            remove_own_entry(&mut g, &self.session_id, &self.stream_ended);
            return;
        }
        // Slow path: lock is held; schedule a removal task. Only safe
        // if a tokio runtime is reachable from this thread.
        let senders = self.senders.clone();
        let session_id = std::mem::take(&mut self.session_id);
        let own = self.stream_ended.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let mut tunnels = senders.write().await;
                remove_own_entry(&mut tunnels, &session_id, &own);
            });
        } else {
            warn!(
                session_id = %session_id,
                "TunnelGuard dropped outside a tokio runtime; entry not removed",
            );
        }
    }
}
