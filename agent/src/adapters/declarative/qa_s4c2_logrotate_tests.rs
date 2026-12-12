//! VEZHA-208 S4c-2 QA: the log tail against a REAL `logrotate` (Unix only, ignored: they need the `logrotate`
//! binary and run for minutes; the numbers are printed).
//!
//! A writer thread appends numbered lines at a rate; `logrotate -f` rotates the log in a loop (copytruncate, or
//! create); the tail (the real `LogSource`) polls at an interval that has no phase relation to the rotations.
//! After the last rotation the tail polls until it is quiet. Three numbers come out: lines WRITTEN (the writer's
//! count), lines ON DISK (in the live file and every rotated file: what the rotator did not destroy), and lines
//! COUNTED by the tail (and the sum of their ids, so that a loss and a duplicate cannot hide each other).
//! `written - on_disk` is the rotator's loss (the copy-to-truncate window), `on_disk - counted` is the tail's.
//!
//! The test uses only `LogSource::new` and `run`, so the same file runs against the tree before S4c-2 (the old
//! agent) for the comparison.
//!
//! Knobs (environment): QA_LR_MODE = copytruncate | create, QA_LR_WRITER = held | perline, QA_LR_RATE (lines/s),
//! QA_LR_POLL_MS, QA_LR_ROTATIONS, QA_LR_SPACING_MS (mean time between rotations), QA_LR_HUP_MS (create + held:
//! the delay before the writer reopens, a `postrotate` signal), QA_LR_PREPOLL = 1 (the controller polls right
//! before each rotation: what the tail has not read at the truncation is then as small as it can be), QA_LR_SEED.

#![cfg(unix)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::emit::Emitter;
use super::sources::log_parse::LogSource;
use super::sources::Source;
use super::testkit::*;

const DEF: &str = "schema = 1\nid = \"lg\"\nname = \"L\"\nseries_budget = 50\n[source]\nkind = \"log_parse\"\n[metrics.lines]\nkind = \"counter\"\nexpr = 'ERROR id=\\d+'\n[metrics.ids]\nkind = \"counter\"\nexpr = 'ERROR id=(?P<value>\\d+)'\n";

fn env(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

fn env_u64(name: &str, default: u64) -> u64 {
    env(name, &default.to_string()).parse().unwrap()
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

fn poll_once(src: &LogSource, seen: &Mutex<(f64, f64)>) {
    let mut em = Emitter::new("lg", "inst", 50);
    src.run(&mut em, Instant::now()).unwrap();
    let rows: Vec<_> = em.into_points().iter().map(row).collect();
    let get = |name: &str| value_of(&rows, &format!("app.lg.{name}"), "").unwrap_or(0.0);
    *seen.lock().unwrap() = (get("lines"), get("ids"));
}

/// Lines and the sum of ids in every file of the log directory.
fn on_disk(dir: &Path) -> (u64, f64) {
    let (mut lines, mut ids) = (0u64, 0f64);
    for entry in std::fs::read_dir(dir).unwrap() {
        let p = entry.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        if !name.starts_with("app.log") {
            continue;
        }
        let text = std::fs::read(&p).unwrap();
        let mut parts: Vec<&[u8]> = text.split(|b| *b == b'\n').collect();
        // the last part is what follows the last line break: not a line (empty, or a line cut by a copy)
        parts.pop();
        for l in parts {
            if let Some(rest) = l.strip_prefix(b"ERROR id=") {
                let n: String = rest
                    .iter()
                    .take_while(|b| b.is_ascii_digit())
                    .map(|b| *b as char)
                    .collect();
                if let Ok(id) = n.parse::<u64>() {
                    lines += 1;
                    ids += id as f64;
                }
            }
        }
    }
    (lines, ids)
}

struct Writer {
    stop: Arc<AtomicBool>,
    hup: Arc<AtomicBool>,
    written: Arc<AtomicU64>,
    ids: Arc<Mutex<f64>>,
    /// While set the writer writes nothing and its schedule does not move (no burst afterwards).
    paused: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

fn start_writer(path: PathBuf, kind: String, rate: u64) -> Writer {
    let stop = Arc::new(AtomicBool::new(false));
    let hup = Arc::new(AtomicBool::new(false));
    let paused = Arc::new(AtomicBool::new(false));
    let written = Arc::new(AtomicU64::new(0));
    let ids = Arc::new(Mutex::new(0f64));
    let (s, h, w, i) = (stop.clone(), hup.clone(), written.clone(), ids.clone());
    let p = paused.clone();
    let handle = std::thread::spawn(move || {
        let open = || {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .unwrap()
        };
        let mut file = if kind == "held" { Some(open()) } else { None };
        let started = Instant::now();
        let mut n = 0u64;
        let mut lag = Duration::ZERO;
        while !s.load(Ordering::Acquire) {
            if p.load(Ordering::Acquire) {
                let since = Instant::now();
                while p.load(Ordering::Acquire) && !s.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                lag += since.elapsed();
                continue;
            }
            let due = (started.elapsed().saturating_sub(lag).as_secs_f64() * rate as f64) as u64;
            while n < due {
                n += 1;
                if h.swap(false, Ordering::AcqRel) && kind == "held" {
                    file = Some(open());
                }
                let line = format!("ERROR id={n} {}\n", "x".repeat((n % 40) as usize));
                match file.as_mut() {
                    Some(f) => f.write_all(line.as_bytes()).unwrap(),
                    None => open().write_all(line.as_bytes()).unwrap(),
                }
                w.store(n, Ordering::Release);
                *i.lock().unwrap() += n as f64;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    });
    Writer {
        stop,
        hup,
        paused,
        written,
        ids,
        handle: Some(handle),
    }
}

fn logrotate(conf: &Path, state: &Path) {
    let out = Command::new("logrotate")
        .arg("-f")
        .arg("-s")
        .arg(state)
        .arg(conf)
        .output()
        .expect("logrotate must be installed");
    assert!(
        out.status.success(),
        "logrotate failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
#[ignore = "needs logrotate; runs for minutes; prints the numbers"]
fn qa_real_logrotate_run() {
    let mode = env("QA_LR_MODE", "copytruncate");
    let writer_kind = env("QA_LR_WRITER", "held");
    let rate = env_u64("QA_LR_RATE", 200);
    let poll_ms = env_u64("QA_LR_POLL_MS", 1000);
    let rotations = env_u64("QA_LR_ROTATIONS", 100);
    let spacing_ms = env_u64("QA_LR_SPACING_MS", 1000);
    let hup_ms = env_u64("QA_LR_HUP_MS", 50);
    // 1: poll right before each rotation; 2: the writer is also paused from the poll to the end of the
    // rotation, so nothing is written between the copy and the truncate and nothing is unread at the
    // truncation: what the tail still loses is its own (the regrow it cannot see)
    let prepoll_mode = env_u64("QA_LR_PREPOLL", 0);
    let prepoll = prepoll_mode >= 1;
    let mut rng = Rng(env_u64("QA_LR_SEED", 7) | 1);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.log");
    std::fs::write(&path, "").unwrap();
    let conf = dir.path().join("lr.conf");
    let state = dir.path().join("lr.state");
    let flag = match mode.as_str() {
        "copytruncate" => "copytruncate",
        _ => "create 0644",
    };
    std::fs::write(
        &conf,
        format!(
            "{} {{\n  rotate 100000\n  nocompress\n  missingok\n  nodateext\n  {}\n}}\n",
            path.display(),
            flag
        ),
    )
    .unwrap();

    let binding = format!("file = '{}'", path.to_string_lossy());
    let src = Arc::new(LogSource::new(&plan(DEF, &binding)).unwrap());
    let seen = Arc::new(Mutex::new((0f64, 0f64)));
    poll_once(&src, &seen);
    let writer = start_writer(path.clone(), writer_kind.clone(), rate);

    let polling = Arc::new(AtomicBool::new(true));
    let poller = {
        let (src, seen, polling) = (src.clone(), seen.clone(), polling.clone());
        std::thread::spawn(move || {
            while polling.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(poll_ms));
                poll_once(&src, &seen);
            }
        })
    };

    std::thread::sleep(Duration::from_millis(spacing_ms / 2));
    for _ in 0..rotations {
        if prepoll_mode == 2 {
            writer.paused.store(true, Ordering::Release);
            std::thread::sleep(Duration::from_millis(5));
        }
        if prepoll {
            poll_once(&src, &seen);
        }
        logrotate(&conf, &state);
        if prepoll_mode == 2 {
            writer.paused.store(false, Ordering::Release);
        }
        if mode == "create" && writer_kind == "held" {
            std::thread::sleep(Duration::from_millis(hup_ms));
            writer.hup.store(true, Ordering::Release);
        }
        let jitter = 800 + rng.next() % 400;
        std::thread::sleep(Duration::from_millis(spacing_ms * jitter / 1000));
    }
    writer.stop.store(true, Ordering::Release);
    let mut writer = writer;
    writer.handle.take().unwrap().join().unwrap();
    polling.store(false, Ordering::Release);
    poller.join().unwrap();
    for _ in 0..30 {
        poll_once(&src, &seen);
        std::thread::sleep(Duration::from_millis(50));
    }

    let written = writer.written.load(Ordering::Acquire);
    let written_ids = *writer.ids.lock().unwrap();
    let (disk, disk_ids) = on_disk(dir.path());
    let (counted, counted_ids) = *seen.lock().unwrap();
    eprintln!(
        "QA_LR mode={mode} writer={writer_kind} rate={rate}/s poll={poll_ms}ms rotations={rotations} spacing={spacing_ms}ms hup={hup_ms}ms prepoll={prepoll} \
         WRITTEN={written} ON_DISK={disk} COUNTED={counted} | rotator_lost={} tail_lost={} (ids: written={written_ids} disk={disk_ids} counted={counted_ids})",
        written as i64 - disk as i64,
        disk as i64 - counted as i64
    );
}
