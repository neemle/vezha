//! Signed definition packs (VEZHA-208 S3): collector definitions that arrive after the agent was built,
//! without code and without trust in the transport.
//!
//! * [`format`]: the container, the signed message, the key list, the verification (pure; the signer tool
//!   includes the same file);
//! * [`policy`]: what a verified pack may contain (definitions only, nothing that enables or points);
//! * [`store`]: where it lives under the agent's data dir, the rollback rule, the atomic replace.
//!
//! THE ORDER IS THE CONTRACT: size, header, key, SIGNATURE, manifest, entry sizes and hashes, and only
//! then (`policy`) the definitions are parsed. The seam is the first step of `loader::load`: the
//! definitions of a pack are one more source of definitions, after the operator's own `collectors/`
//! directory and before the built-in catalog, and they are collectors that nobody started: a pack can
//! never enable anything, set a target or name a credential (its schema has no field for them), so
//! enabling is still the operator's `[collectors.<id>]` table alone. With no key in
//! `agent/collectors/pack-keys.txt` (the default) no pack is loaded.
//!
//! Two more guards sit around the verification (VEZHA-208 S3b): the BUILD's version floor (a `floor <n>` line of
//! `pack-keys.txt`; a validly signed pack below it is refused whatever the data directory says, see
//! `format.rs`), and the mode and owner of the pack directory and files (a directory or file that everyone can
//! write to, or that belongs to neither root nor the agent's user, is refused with one loud error, see
//! `store.rs`).

pub mod format;
pub mod policy;
pub mod store;

use std::path::Path;

use format::{PackError, PackKeys};
use store::{Incoming, PackStore, ACTIVE_FILE, INCOMING_DIR};

use crate::adapters::declarative::definition::Definition;

/// What the packs directory gave the loader.
#[derive(Default)]
pub struct PackLoad {
    pub definitions: Vec<Definition>,
    /// What was found in `incoming/` and what became of it.
    pub incoming: Vec<Incoming>,
    /// The name and version of the active pack that was loaded.
    pub active: Option<(String, u64)>,
    /// Why the active pack (or the whole directory) was not loaded.
    pub error: Option<PackError>,
}

fn anything_there(dir: &Path) -> bool {
    let has = |p: std::path::PathBuf| std::fs::symlink_metadata(p).is_ok();
    if has(dir.join(ACTIVE_FILE)) {
        return true;
    }
    std::fs::read_dir(dir.join(INCOMING_DIR))
        .map(|d| {
            d.filter_map(Result::ok)
                .any(|e| e.file_name().to_string_lossy().ends_with(".vpack"))
        })
        .unwrap_or(false)
}

/// Install what was dropped into `incoming/`, then load the active pack, under `keys` (the list of the
/// build, or one a test gives). Silent and cheap when there is no pack directory; with no key and a pack
/// present, ONE error and nothing is touched.
pub fn load_with_keys(dir: &Path, keys: Result<PackKeys, PackError>) -> PackLoad {
    let mut out = PackLoad::default();
    if !anything_there(dir) {
        return out;
    }
    let keys = match keys {
        Ok(keys) if !keys.is_empty() => keys,
        Ok(_) => {
            out.error = Some(PackError::NoKeys);
            return out;
        }
        Err(e) => {
            out.error = Some(e);
            return out;
        }
    };
    let store = PackStore::new(dir.to_path_buf());
    load_from(&store, &keys, out)
}

/// The same, from a store (the tests give one that judges owners as another user would).
pub(super) fn load_from(store: &PackStore, keys: &PackKeys, mut out: PackLoad) -> PackLoad {
    // a directory that everyone can write to, or that belongs to somebody else, is not a place to read a
    // pack from: one error, nothing touched (VEZHA-208 S3 QA F-12)
    if let Err(e) = store.check_dir() {
        out.error = Some(e);
        return out;
    }
    out.incoming = store.process_incoming(keys);
    match store.load_active(keys) {
        Ok(Some(pack)) => {
            out.active = Some((pack.name, pack.pack_version));
            out.definitions = pack.definitions;
        }
        Ok(None) => {}
        Err(e) => out.error = Some(e),
    }
    out
}
