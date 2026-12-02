//! Where a pack lives and how it is replaced (VEZHA-208 S3).
//!
//! ```text
//! <data dir>/packs/
//!     active.vpack     the installed pack, as signed (verified AGAIN at every load)
//!     state.toml       last_seen_version, last_seen_sha256: the highest pack this agent has accepted
//!     incoming/        where an operator (or, later, a command of the backend) drops *.vpack files
//! ```
//!
//! THE ROLLBACK RULE. `pack_version` only goes up. A pack whose version is LOWER than `last_seen_version`
//! is refused (a replayed old pack, or a downgrade, that a still-valid signature would otherwise let
//! through); the SAME version is accepted only if it is the very same file (its SHA-256 is the recorded
//! one: installing it twice changes nothing); a higher version replaces the active pack. `state.toml`
//! outlives `active.vpack`: deleting the active pack does not reset the counter. To go back to
//! older definitions the publisher signs a NEW pack with a higher version that holds them; to reset the
//! counter on one machine (a build with a new key, a lab) the operator deletes `state.toml` by hand, a
//! local administrator's action that no network input can cause. A `state.toml` that is not readable
//! fails closed: nothing is installed or loaded until it is fixed.
//!
//! THE VERSION FLOOR. Under the counter sits the BUILD's floor (the `floor` line of `pack-keys.txt`, judged by
//! `verify_pack`): a pack below it is refused on every path (install and load) whatever `state.toml` says or
//! does not say, so deleting the state file (or a fresh install) reopens the door only down to the floor.
//!
//! WHO MAY WRITE HERE (VEZHA-208 S3 QA F-12). The directory (`packs/`) and the drop-box (`incoming/`) are
//! refused when everyone can write to them or when they belong to neither root nor the user the agent runs
//! as; a pack file (the active pack, `state.toml`, a file of the drop-box) is refused when everyone can write
//! to it or it belongs to neither. `packs/` is made private (mode 0700) by the agent. Refusing is loud (one
//! error line with a fixed sentence) and reads nothing: no pack is installed or loaded from such a place.
//! Unix only: on Windows the directory keeps the access list it inherits, as `agent.toml` does.
//!
//! ATOMIC REPLACE. Each file is written to a private temporary file in the same directory (created new,
//! flushed) and renamed over its name; the pack first, the state second. A crash between the two leaves
//! the new pack with the old counter, which the next load repairs (it records the higher version); it
//! never leaves a half-written pack. Nothing is ever deleted: a processed file of `incoming/` is renamed
//! `.done` or `.rejected`.

use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::format::{
    hex_decode_lower, hex_encode, verify_pack, PackError, PackKeys, MAX_PACK_BYTES,
};
use super::policy::definitions_of;
use crate::adapters::declarative::definition::Definition;

pub const ACTIVE_FILE: &str = "active.vpack";
pub const STATE_FILE: &str = "state.toml";
pub const INCOMING_DIR: &str = "incoming";
pub const MAX_INCOMING: usize = 8;
const MAX_STATE_BYTES: u64 = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    pub name: String,
    pub pack_version: u64,
    pub kid: String,
    pub definitions: usize,
    /// The version that was active before (the counter's old value), if any.
    pub previous: Option<u64>,
    /// The very same pack was already the last one seen: nothing changed.
    pub unchanged: bool,
}

#[derive(Debug, Clone)]
pub struct LoadedPack {
    pub name: String,
    pub pack_version: u64,
    pub definitions: Vec<Definition>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incoming {
    /// The file name inside `incoming/` (a name the operator chose).
    pub file: String,
    pub result: Result<Installed, PackError>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    last_seen_version: u64,
    last_seen_sha256: String,
}

pub struct PackStore {
    dir: PathBuf,
    trust: Trust,
}

/// Who may own what the store reads: root and the user the agent runs as (the module documentation).
#[derive(Debug, Clone, Copy)]
pub struct Trust {
    #[cfg_attr(not(unix), allow(dead_code))]
    euid: u32,
}

impl Trust {
    /// The user this process runs as.
    pub fn current() -> Self {
        #[cfg(unix)]
        {
            Self {
                euid: nix::unistd::geteuid().as_raw(),
            }
        }
        #[cfg(not(unix))]
        {
            Self { euid: 0 }
        }
    }

    /// A trust of another user (the tests judge a file that belongs to somebody else).
    #[cfg(test)]
    pub fn of_user(euid: u32) -> Self {
        Self { euid }
    }
}

/// Root and the agent's own user may own a pack, a pack file and the pack directory.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn owner_is_trusted(owner: u32, trust: Trust) -> bool {
    owner == 0 || owner == trust.euid
}

/// Can anybody (the `other` class) write to something with this mode?
#[cfg_attr(not(unix), allow(dead_code))]
pub fn writable_by_everyone(mode: u32) -> bool {
    mode & 0o002 != 0
}

/// What a directory or a file is judged as, so that the refusal says which one it was.
#[derive(Clone, Copy)]
enum Place {
    PackDir,
    DropBox,
    File,
}

#[cfg(unix)]
fn judge(meta: &std::fs::Metadata, place: Place, trust: Trust) -> Result<(), PackError> {
    use std::os::unix::fs::MetadataExt;
    if writable_by_everyone(meta.mode()) {
        return Err(PackError::Unsafe(match place {
            Place::PackDir => {
                "the pack directory is writable by everyone: no pack is read, installed or loaded"
            }
            Place::DropBox => {
                "the pack drop-box (incoming/) is writable by everyone: nothing is installed from it"
            }
            Place::File => "a pack file is writable by everyone and is refused",
        }));
    }
    if !owner_is_trusted(meta.uid(), trust) {
        return Err(PackError::Unsafe(match place {
            Place::PackDir => "the pack directory belongs to neither root nor the agent's user: no pack is read, installed or loaded",
            Place::DropBox => "the pack drop-box (incoming/) belongs to neither root nor the agent's user: nothing is installed from it",
            Place::File => "a pack file belongs to neither root nor the agent's user and is refused",
        }));
    }
    Ok(())
}

#[cfg(not(unix))]
fn judge(_meta: &std::fs::Metadata, _place: Place, _trust: Trust) -> Result<(), PackError> {
    Ok(())
}

/// The directory at `path`, judged (following a link, as the rest of the loader does); a directory that is
/// not there is nothing to judge.
fn check_place(path: &Path, place: Place, trust: Trust) -> Result<(), PackError> {
    match std::fs::metadata(path) {
        Ok(meta) => judge(&meta, place, trust),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(PackError::Io("the file cannot be read")),
    }
}

/// `O_NOFOLLOW` on a link fails with `ELOOP`.
#[cfg(unix)]
fn is_link_refusal(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(libc::ELOOP)
}

#[cfg(not(unix))]
fn is_link_refusal(_e: &std::io::Error) -> bool {
    false
}

/// A regular file (not a link, not a pipe) of at most `max` bytes, read whole.
pub(in crate::adapters::declarative) fn read_regular(
    path: &Path,
    max: u64,
    trust: Trust,
) -> Result<Vec<u8>, PackError> {
    // The type is judged on the OPEN file (fstat), not on a path that can change between a check and the
    // open (VEZHA-208 S3 QA F-6): on Unix the open does not follow a link (`O_NOFOLLOW`) and does not
    // block on a FIFO swapped in at that name (`O_NONBLOCK`), which would hold the loader for ever.
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    {
        // no `O_NOFOLLOW` here (not built or run in this review): the link is refused by its own metadata
        match std::fs::symlink_metadata(path) {
            Ok(m) if !m.is_file() => return Err(PackError::Io("the file is not a regular file")),
            _ => {}
        }
    }
    let file = options.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            PackError::Io("the file is not there")
        } else if is_link_refusal(&e) {
            PackError::Io("the file is not a regular file")
        } else {
            PackError::Io("the file cannot be read")
        }
    })?;
    let meta = file
        .metadata()
        .map_err(|_| PackError::Io("the file cannot be read"))?;
    if !meta.is_file() {
        return Err(PackError::Io("the file is not a regular file"));
    }
    // who owns it and who can write to it: judged on the OPEN file, like its type
    judge(&meta, Place::File, trust)?;
    if meta.len() > max {
        return Err(PackError::TooLarge);
    }
    let mut bytes = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| PackError::Io("the file cannot be read"))?;
    if bytes.len() as u64 > max {
        return Err(PackError::TooLarge);
    }
    Ok(bytes)
}

/// Atomic replace, with the module's error (the temporary file and the rename are `atomic.rs`).
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), PackError> {
    crate::adapters::declarative::atomic::write_atomic(path, bytes)
        .map_err(|_| PackError::Io("the file cannot be written or put in place"))
}

impl PackStore {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            trust: Trust::current(),
        }
    }

    /// A store that judges owners as `trust` does (the tests give another user's).
    #[cfg(test)]
    pub fn with_trust(dir: PathBuf, trust: Trust) -> Self {
        Self { dir, trust }
    }

    #[cfg(test)]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The pack directory itself: refused when everyone can write to it or when it belongs to neither root
    /// nor the agent's user; a directory that is not there is fine (nothing to read).
    pub fn check_dir(&self) -> Result<(), PackError> {
        check_place(&self.dir, Place::PackDir, self.trust)
    }

    /// Make the pack directory private (mode 0700) if it is not there; its parents are made as the data
    /// directory always was.
    fn make_dir(&self) -> Result<(), PackError> {
        let fail = || PackError::Io("the pack directory cannot be made");
        if let Some(parent) = self.dir.parent() {
            std::fs::create_dir_all(parent).map_err(|_| fail())?;
        }
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&self.dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(_) => Err(fail()),
        }
    }

    fn state(&self) -> Result<Option<(u64, [u8; 32])>, PackError> {
        let bytes = match read_regular(&self.dir.join(STATE_FILE), MAX_STATE_BYTES, self.trust) {
            Ok(b) => b,
            Err(PackError::Io("the file is not there")) => return Ok(None),
            Err(e @ PackError::Unsafe(_)) => return Err(e),
            Err(_) => return Err(PackError::State),
        };
        let text = String::from_utf8(bytes).map_err(|_| PackError::State)?;
        let state: State = toml::from_str(&text).map_err(|_| PackError::State)?;
        let sha: [u8; 32] = hex_decode_lower(&state.last_seen_sha256)
            .and_then(|b| b.try_into().ok())
            .ok_or(PackError::State)?;
        Ok(Some((state.last_seen_version, sha)))
    }

    /// The highest version this agent has accepted, if any.
    #[cfg(test)]
    pub fn last_seen(&self) -> Result<Option<u64>, PackError> {
        Ok(self.state()?.map(|(v, _)| v))
    }

    fn record(&self, version: u64, sha: &[u8; 32]) -> Result<(), PackError> {
        self.make_dir()?;
        write_atomic(
            &self.dir.join(STATE_FILE),
            format!(
                "last_seen_version = {version}\nlast_seen_sha256 = \"{}\"\n",
                hex_encode(sha)
            )
            .as_bytes(),
        )
    }

    /// Verify, check the rollback rule and put the pack in place (see the module documentation).
    pub fn install(&self, bytes: &[u8], keys: &PackKeys) -> Result<Installed, PackError> {
        self.check_dir()?;
        let verified = verify_pack(bytes, keys)?;
        let definitions = definitions_of(&verified)?;
        let state = self.state()?;
        let previous = state.as_ref().map(|(v, _)| *v);
        let mut unchanged = false;
        if let Some((last, sha)) = &state {
            if verified.pack_version < *last {
                return Err(PackError::Rollback);
            }
            if verified.pack_version == *last {
                if *sha != verified.sha256 {
                    return Err(PackError::Replay);
                }
                // the very same pack: unchanged, if the active file really holds it
                unchanged = read_regular(
                    &self.dir.join(ACTIVE_FILE),
                    MAX_PACK_BYTES as u64,
                    self.trust,
                )
                .map(|active| active == bytes)
                .unwrap_or(false);
            }
        }
        if !unchanged {
            self.make_dir()?;
            write_atomic(&self.dir.join(ACTIVE_FILE), bytes)?;
            self.record(verified.pack_version, &verified.sha256)?;
        }
        Ok(Installed {
            name: verified.name,
            pack_version: verified.pack_version,
            kid: verified.kid,
            definitions: definitions.len(),
            previous,
            unchanged,
        })
    }

    /// The active pack, verified again: `Ok(None)` when there is none.
    pub fn load_active(&self, keys: &PackKeys) -> Result<Option<LoadedPack>, PackError> {
        self.check_dir()?;
        let path = self.dir.join(ACTIVE_FILE);
        let bytes = match read_regular(&path, MAX_PACK_BYTES as u64, self.trust) {
            Ok(b) => b,
            Err(PackError::Io("the file is not there")) => return Ok(None),
            Err(e) => return Err(e),
        };
        let verified = verify_pack(&bytes, keys)?;
        let definitions = definitions_of(&verified)?;
        match self.state()? {
            Some((last, _)) if verified.pack_version < last => return Err(PackError::Rollback),
            Some((last, sha)) if verified.pack_version == last && sha != verified.sha256 => {
                return Err(PackError::Replay)
            }
            Some((last, _)) if verified.pack_version == last => {}
            // a newer pack than the record (a crash between the two writes) or no record: repair it
            _ => {
                let _ = self.record(verified.pack_version, &verified.sha256);
            }
        }
        Ok(Some(LoadedPack {
            name: verified.name,
            pack_version: verified.pack_version,
            definitions,
        }))
    }

    /// Install what was dropped into `incoming/` (at most [`MAX_INCOMING`] files, by name), and rename
    /// each file `.done` or `.rejected`. Silent (and cheap) when the directory is not there.
    pub fn process_incoming(&self, keys: &PackKeys) -> Vec<Incoming> {
        let dir = self.dir.join(INCOMING_DIR);
        // the pack directory first, then the drop-box: a place that others can write to or that belongs to
        // somebody else is refused with one error and nothing in it is touched
        for (path, place) in [(&self.dir, Place::PackDir), (&dir, Place::DropBox)] {
            if let Err(e) = check_place(path, place, self.trust) {
                return vec![Incoming {
                    file: INCOMING_DIR.to_string(),
                    result: Err(e),
                }];
            }
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return Vec::new();
        };
        let mut files: Vec<String> = entries
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.ends_with(".vpack") && !n.starts_with('.'))
            .collect();
        files.sort();
        let mut results = Vec::new();
        if files.len() > MAX_INCOMING {
            results.push(Incoming {
                file: INCOMING_DIR.to_string(),
                result: Err(PackError::Limits),
            });
            files.truncate(MAX_INCOMING);
        }
        for file in files {
            let path = dir.join(&file);
            let result = read_regular(&path, MAX_PACK_BYTES as u64, self.trust)
                .and_then(|bytes| self.install(&bytes, keys));
            let suffix = if result.is_ok() { "done" } else { "rejected" };
            let _ = std::fs::rename(&path, dir.join(format!("{file}.{suffix}")));
            results.push(Incoming { file, result });
        }
        results
    }
}
