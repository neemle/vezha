//! The local sockets and their owners (VEZHA-208 S3): the listening TCP sockets of `/proc/net/tcp` and
//! `/proc/net/tcp6`, and the name of the process that owns each (`/proc/<pid>/fd` and `comm`).
//!
//! READ-ONLY and LOCAL: a listening socket is, by what it is, one of this machine's own; nothing here
//! opens a connection, sends a packet or looks at another host. It is bounded: a file of at most 4 MiB
//! and 20 000 lines, at most 4096 processes and 100 000 descriptors looked at, and a deadline for the whole
//! walk. It is silent: a file that is not there (macOS, Windows, a container without the file) or a process
//! that cannot be read (not root) is no entry, not an error.
//!
//! `/proc` is a parameter (`proc_root`), so that the tests give it a directory of fixtures.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::Instant;

pub const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_LINES: usize = 20_000;
pub const MAX_PIDS: usize = 4096;
pub const MAX_FDS_PER_PID: usize = 4096;
pub const MAX_FDS_TOTAL: usize = 100_000;

/// One listening TCP socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listener {
    pub addr: IpAddr,
    pub port: u16,
    pub inode: u64,
    /// The `comm` of the owning process, when it could be read.
    pub process: Option<String>,
}

/// The address words of `/proc/net/tcp*` are the kernel's 32-bit words printed in the machine's byte order.
fn word_bytes(word: u32) -> [u8; 4] {
    if cfg!(target_endian = "little") {
        word.to_le_bytes()
    } else {
        word.to_be_bytes()
    }
}

fn parse_addr(hex: &str) -> Option<IpAddr> {
    match hex.len() {
        8 => Some(IpAddr::V4(Ipv4Addr::from(word_bytes(
            u32::from_str_radix(hex, 16).ok()?,
        )))),
        32 => {
            let mut bytes = [0u8; 16];
            for (i, chunk) in bytes.chunks_mut(4).enumerate() {
                let word = u32::from_str_radix(hex.get(i * 8..i * 8 + 8)?, 16).ok()?;
                chunk.copy_from_slice(&word_bytes(word));
            }
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

/// The listening sockets of one `/proc/net/tcp` text (state `0A`), without owners. Malformed lines are
/// skipped.
pub fn parse_net_tcp(text: &str) -> Vec<Listener> {
    let mut out = Vec::new();
    for line in text.lines().skip(1).take(MAX_LINES) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 || f[3] != "0A" {
            continue;
        }
        let Some((addr_hex, port_hex)) = f[1].split_once(':') else {
            continue;
        };
        let (Some(addr), Ok(port), Ok(inode)) = (
            parse_addr(addr_hex),
            u16::from_str_radix(port_hex, 16),
            f[9].parse::<u64>(),
        ) else {
            continue;
        };
        if port != 0 {
            out.push(Listener {
                addr,
                port,
                inode,
                process: None,
            });
        }
    }
    out
}

fn read_bounded(path: &Path) -> Option<String> {
    // a /proc file reports a size of 0: the size is not checked, the read is capped
    if !std::fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let mut text = String::new();
    file.take(MAX_FILE_BYTES).read_to_string(&mut text).ok()?;
    Some(text)
}

/// The listening sockets of `proc_root`, IPv4 then IPv6, each once (a dual-stack socket appears in both
/// files and is kept as the kernel lists it), in the order of the files.
pub fn listeners(proc_root: &Path) -> Vec<Listener> {
    let mut all = Vec::new();
    for name in ["tcp", "tcp6"] {
        if let Some(text) = read_bounded(&proc_root.join("net").join(name)) {
            all.extend(parse_net_tcp(&text));
        }
    }
    all
}

/// Fill in `process` of each listener from `proc_root/<pid>/fd` and `comm`. Stops at `deadline` and at
/// the bounds of the module documentation; a listener whose owner could not be found keeps `None`.
/// Returns how many descriptor entries were looked at (what a test pins the per-process and total bounds
/// with: S3 QA F-7).
pub fn attach_owners(proc_root: &Path, listeners: &mut [Listener], deadline: Instant) -> usize {
    let mut wanted: HashSet<u64> = listeners.iter().map(|l| l.inode).collect();
    if wanted.is_empty() {
        return 0;
    }
    let Ok(dir) = std::fs::read_dir(proc_root) else {
        return 0;
    };
    let mut owners: HashMap<u64, String> = HashMap::new();
    let mut fds_seen = 0usize;
    for entry in dir.filter_map(Result::ok).take(MAX_PIDS * 4) {
        if wanted.is_empty() || Instant::now() >= deadline || fds_seen >= MAX_FDS_TOTAL {
            break;
        }
        let name = entry.file_name();
        let Some(pid) = name
            .to_str()
            .filter(|n| n.bytes().all(|b| b.is_ascii_digit()))
        else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else {
            continue; // a process of another user, or gone: no owner
        };
        let mut matched: Vec<u64> = Vec::new();
        for fd in fds.filter_map(Result::ok).take(MAX_FDS_PER_PID) {
            fds_seen += 1;
            let Ok(target) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let Some(inode) = target
                .to_str()
                .and_then(|t| t.strip_prefix("socket:["))
                .and_then(|t| t.strip_suffix(']'))
                .and_then(|t| t.parse::<u64>().ok())
            else {
                continue;
            };
            if wanted.contains(&inode) {
                matched.push(inode);
            }
        }
        if matched.is_empty() {
            continue;
        }
        let comm = std::fs::read_to_string(proc_root.join(pid).join("comm")).unwrap_or_default();
        let comm: String = comm
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(16)
            .collect();
        if comm.is_empty() {
            continue;
        }
        for inode in matched {
            wanted.remove(&inode);
            owners.insert(inode, comm.clone());
        }
    }
    for l in listeners.iter_mut() {
        l.process = owners.get(&l.inode).cloned();
    }
    fds_seen
}
