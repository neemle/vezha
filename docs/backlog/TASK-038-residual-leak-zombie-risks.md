# TASK-038 — Residual leak / zombie-thread risks (post v1.11.13)

**Status:** `DONE`
**Created:** 2026-05-01
**Updated:** 2026-05-01

**Progress:**
- ✅ TASK-038-D (v1.11.15) — VncManager Drop cancels every active
  session token.
- ✅ TASK-038-F (v1.11.15) — SNAPSHOT_IN_FLIGHT replaced with
  SnapshotGuard RAII type.
- ✅ TASK-038-A (v1.11.16) — PtySession keepalive thread now uses a
  Condvar; Drop wakes it via notify_all instead of leaving it asleep
  for up to 15 s.
- ✅ TASK-038-B (v1.11.16) — PtySession::Drop documents the kill
  ordering (notify_all → child.kill) and the read thread's reliance
  on the resulting EOF; the docker-exec path now also has the
  alive_cv field for parity (unused but symmetric).
- ✅ TASK-038-E (v1.11.16) — Forensic scan now has a `cancelled`
  flag set by `forensic_delete` and `sweep_forensic_jobs`; the scan
  checks it between files in both passes.

- ✅ TASK-038-C (v1.11.18) — Optional process-group kill on terminal
  shutdown. Off by default (`kill_terminal_process_group = false`);
  set to true in `agent.toml` to send SIGKILL to the negative PID,
  reaping backgrounded jobs (`nohup ... &`, `disown`-ed processes)
  that would otherwise survive logout. Linux/macOS only.
- ✅ TASK-038-G (v1.11.19) — `request_shutdown()` flag polled every
  2 s by the scheduler's sleep loop. Wired to `tokio::signal::ctrl_c`
  + SIGTERM in `agent/src/main.rs`; SIGINT/SIGTERM now stop the
  integrity scheduler cleanly instead of leaving it mid-sleep when
  the process exits.

**TASK-038 is fully closed.** All 7 sub-tasks shipped between
v1.11.13 and v1.11.19.

## Raw Request

> ok, so for agent you don't see any even minimal probability for leaks
> and zombie threads that are not killed and it is very think and light?
> document as potential bugs.

## Refined Description

After the cross-stack leak audit shipped in v1.11.12 + v1.11.13 (zombie
tasks / unbounded HashMaps / RAII for tunnel senders / NATS resub
backoff / terminal idle eviction / PtySession child-kill on Drop), seven
smaller risks remain. None are high-volume or production-blocking on
their own — that's why they were left out of the v1.11.13 ship — but
each is worth tracking so they don't accumulate.

**Scope:** Document each as a discrete sub-task with file:line, blast
radius, and a fix sketch. Implementation order is by impact, not by
sub-task ID.

**Non-goals:**
- Re-doing the v1.11.12 / v1.11.13 fixes (already in main).
- Fundamental architecture changes (e.g. moving everything to one
  supervisor task).

**Impacted UCs:** Agent long-run stability (multi-day uptime); host
process hygiene under terminal use.

**Dependencies:** v1.11.13 must be deployed and observed for ≥ 7 days
first to confirm the headline fixes hold before chasing tail risk.

**Risks / Open Questions:**
- TASK-038-C (PTY sub-process orphaning) is partly by-design — fixing
  it changes user-visible behaviour for `nohup` use.
- TASK-038-G (integrity scheduler shutdown) is harmless in practice;
  including for completeness only.

## Estimation

**Level:** `MEDIUM`
**Justification:** Seven independent fixes, each LOW–VERY LOW. None
require new architecture; each is a small, targeted edit in one or two
files. Aggregate effort is medium because of the count.

## Sub-tasks

| Sub-task ID | Title | Estimation | Status | Depends On |
|---|---|---|---|---|
| TASK-038-A | PtySession keepalive thread: replace 15 s sleep with cancellable wake | VERY LOW | OPEN | — |
| TASK-038-B | PtySession read thread: belt-and-braces — explicit master-pty close on Drop | VERY LOW | OPEN | — |
| TASK-038-C | PTY child sub-processes: kill the whole process group, not just the shell | LOW | OPEN | — |
| TASK-038-D | VncManager: add Drop impl that calls stop_all() | VERY LOW | OPEN | — |
| TASK-038-E | Forensic scan: add cancel token; abort scan when client navigates away | LOW | OPEN | — |
| TASK-038-F | SNAPSHOT_IN_FLIGHT: replace AtomicBool guard with RAII wrapper | VERY LOW | OPEN | — |
| TASK-038-G | Integrity scheduler: clean shutdown on agent stop signal | VERY LOW | OPEN | — |

## Detail

### TASK-038-A — Keepalive sleep is not cancellable

**File:** `agent/src/terminal/pty_session.rs:138-154`

The keepalive thread polls `ka_alive` after a fixed `std::thread::sleep(15s)`.
On Drop the alive flag flips false but the thread keeps sleeping until
the next tick — up to 15 s of "ghost" thread per session before it
exits. Not a leak (always finite), but it shows up in thread counts
during a busy reconnect cycle.

**Fix:** Replace the bare `sleep` with a `std::sync::Condvar` (or
`tokio::sync::Notify` with a paired runtime handle). Drop signals,
keepalive wakes immediately, exits cleanly.

### TASK-038-B — Read thread relies on `child.kill()` for EOF

**File:** `agent/src/terminal/pty_session.rs:71-110`

The detached read thread blocks in `reader.read(&mut buf)` indefinitely
until the PTY master sees EOF, which only happens after `child.kill()`
in our Drop. On every supported OS that's reliable, but if `kill()`
silently fails (PID already reaped, permissions edge case), the read
thread blocks forever holding a buffer + a tokio runtime handle.

**Fix:** In Drop, after `child.kill()`, also explicitly drop the
master-pty handle (closes the slave fd from our side). Either path
yields read EOF.

### TASK-038-C — PTY sub-processes survive shell kill

**File:** `agent/src/terminal/pty_session.rs:55-60` (Linux/macOS only)

When we kill the shell parent, any still-running children (`nohup`,
backgrounded jobs, detached processes) re-parent to PID 1 instead of
exiting. Not an agent memory leak — it's a host process leak from the
operator's perspective.

**Fix:** Use `setsid()` (via `nix::unistd::setsid` or the
`portable-pty` API if it exposes it) to start the shell in its own
session, then `kill(-pid, SIGKILL)` the whole process group on
shutdown. On Windows the existing `TerminateJobObject`-equivalent
already handles this.

**Caveat:** Some users intentionally background jobs with `disown`
expecting them to survive logout. Document the new behaviour in the
release notes.

### TASK-038-D — VncManager has no `Drop` impl

**File:** `agent/src/vnc/mod.rs:33-115`

`VncManager` owns a `sessions: HashMap<String, CancellationToken>` but
no `Drop`. When the gRPC stream tears down, the manager's `tx` drops,
which closes the channel, which causes capture tasks to exit on their
next `tx.send()` (≈ 100 ms at 10 fps). So in practice it self-cleans —
but the pattern is implicit, not symmetric with the v1.11.12
`CollectorManager` Drop fix.

**Fix:** Mirror the v1.11.12 `CollectorManager` Drop pattern. Implement
`Drop for VncManager` that drains `sessions` and calls `cancel()` on
each token. Avoids the 100-ms tail and makes the contract obvious.

### TASK-038-E — Forensic scan can't be cancelled

**File:** `agent/src/metrics/webstats.rs:1190-1226`

`start_forensic_scan` spawns a `std::thread::spawn` that runs
`run_forensic_scan` to completion. There's no cancel signal; if the
user closes the UI tab partway through a multi-GB log scan, the thread
keeps spending CPU + IO until the scan finishes naturally. The temp
file is reaped at 6 h but the work isn't.

**Fix:** Add an `Arc<AtomicBool>` cancel flag to `ForensicJob`. Have
`run_forensic_scan` check it between files (the natural break point in
the existing loop). Set it from `forensic_delete` (and from
`sweep_forensic_jobs` when evicting Running jobs).

### TASK-038-F — SNAPSHOT_IN_FLIGHT depends on every code path resetting

**File:** `agent/src/integrity.rs:101-110, 295-307`

The single `AtomicBool` gate is set on entry and reset on exit. Both
existing call paths reset correctly, but the design depends on every
future contributor remembering. A panic between set and reset
(currently caught by the std::thread::spawn boundary) is fine; an
early `return` that misses the reset would silently disable scheduled
snapshots forever.

**Fix:** Wrap the gate in a small RAII guard:
```rust
struct SnapshotGuard<'a>(&'a AtomicBool);
impl Drop for SnapshotGuard<'_> {
    fn drop(&mut self) { self.0.store(false, Ordering::SeqCst); }
}
```
`try_acquire` returns `Option<SnapshotGuard>`; reset is automatic on
scope exit. Same defensive style as TASK-038-D's `TunnelGuard`.

### TASK-038-G — Integrity scheduler doesn't stop cleanly

**File:** `agent/src/integrity.rs:83-95`

`spawn_scheduler()` is called once at agent startup and runs a bare
`loop { sleep; run_cycle; }` in a detached `std::thread`. There's no
shutdown channel, so on agent stop the thread is killed mid-`sleep`
when the process exits. No data loss (snapshots use atomic writes),
but no clean shutdown either.

**Fix:** Pass a `tokio::sync::watch::Receiver<bool>` (or a
`CancellationToken`) into the scheduler; check it between sleep and
run_cycle. On the signal, exit the loop. Wire the signal from the
agent's existing shutdown handler.

## Execution Order

Suggested priority by user-visible impact:

1. **TASK-038-D** (VncManager Drop) — pattern symmetry, completes the
   v1.11.12 audit loop.
2. **TASK-038-A** (keepalive condvar) — small, mechanical, removes one
   class of "ghost thread" log noise.
3. **TASK-038-E** (forensic cancel) — saves CPU on abandoned scans.
4. **TASK-038-C** (process group kill) — operator-visible cleanup of
   orphaned host processes.
5. **TASK-038-F** (SNAPSHOT_IN_FLIGHT RAII) — defensive, no current bug.
6. **TASK-038-B** (master-pty drop in PtySession::Drop) — defence in
   depth.
7. **TASK-038-G** (integrity clean shutdown) — by-design today; nice
   to have.

A, B, C, D, F can run in parallel. E and G touch unique files. None
share state with each other.
