//! Who a file is (VEZHA-208 S4c): the identity the tail of the `log_parse` source compares between the
//! file it holds open and what its path names now, which is how it notices a rotation.
//!
//! * Unix: the inode (the volume is not part of it, as before S4c: the behaviour on Linux and macOS is the one
//!   of the S2 code, byte for byte);
//! * Windows: the volume serial number and the file index of `GetFileInformationByHandle`, which is what
//!   `std::os::windows::fs::MetadataExt::file_index` would give (that one is still unstable). A file system that
//!   has no file index (a network share, some FAT drivers: the index is 0) gets the fallback of a
//!   FINGERPRINT: the creation time of the file and the first 64 bytes of it;
//! * another platform: no identity (a rotation by rename is not seen, as before).
//!
//! The decision itself, [`judge`], is plain logic over the values the operating system gave, so that the
//! sequences of a rotation are tested with scripted fakes of [`Identify`] on every platform, and the real
//! files on both.
//!
//! What Windows adds. (1) A rotator can rename or delete a file only if every handle on it allows it, so
//! the tail opens with `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE` (the default of std, set
//! here by name so that the contract does not depend on it). (2) A file that is deleted while the tail holds
//! it stays in the directory as "delete pending" until the handle is closed, and the writer cannot create
//! the name again meanwhile: the tail asks its own handle (`FILE_STANDARD_INFO::DeletePending`) and lets go.
//! A file that was renamed away or deleted with POSIX semantics (what `std::fs::remove_file` does on a
//! current Windows 10 and later) has simply no path for a while: the tail goes on reading the handle until
//! the path names a file again, as it does on Unix. The two kinds of delete are told apart by the name the
//! handle still has (S4c-4, [`Identify::own_name_held`]): the classic one keeps its own name (and holds it
//! against a rotator that wants to create it again), the POSIX one, and a file replaced by a rename over it,
//! has been moved under `\$Extend\$Deleted\` by the file system. (3) Long paths: std prefixes `\\?\` itself.
//!
//! What it does not do: it does not see a rotation that leaves the same identity (a copy over the old file
//! that keeps the index, which is what `copytruncate` is: the signal of the tail is the shape of what it has
//! read, `file_shape.rs`: a file that shrank, or whose bytes before the position are not the ones read, S4c-2);
//! on ReFS the 64 bit file index is the low half of a 128 bit id (a collision is not impossible
//! and is not defended against); the fingerprint cannot tell two files with the same creation time and the
//! same first 64 bytes apart.

use std::fs::File;
use std::io;

/// How many bytes of the head of a file the fingerprint holds (only Windows reads one; the tests name it).
#[cfg(any(windows, test))]
pub const HEAD_BYTES: usize = 64;

/// What is known of a file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Identity {
    /// (volume, index) where the system has them: (0, inode) on Unix, (volume serial, file index) on
    /// Windows. `None` where there is none: the fingerprint then decides.
    pub id: Option<(u64, u64)>,
    /// The creation time in 100 ns ticks (Windows); `None` elsewhere.
    pub created: Option<u64>,
    /// The first bytes of the file; read only when `id` is `None`.
    pub head: Vec<u8>,
}

impl Identity {
    /// The identity of a Unix file.
    pub fn inode(ino: u64) -> Identity {
        Identity {
            id: Some((0, ino)),
            created: None,
            head: Vec::new(),
        }
    }
}

/// What a path names now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seen {
    File(Identity),
    /// Nothing is there (renamed away, or deleted): the held file may still be written.
    Missing,
    /// Something is there that cannot be looked at (a permission, a sharing violation): no evidence.
    Unreadable,
}

impl Seen {
    pub fn of(r: io::Result<Identity>) -> Seen {
        match r {
            Ok(i) => Seen::File(i),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Seen::Missing,
            Err(_) => Seen::Unreadable,
        }
    }
}

/// What the tail does with the file it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Go on reading it.
    Keep,
    /// Read it to its end, let it go, and open the path again from its start: it was rotated away (the
    /// path names another file) or it was deleted under the tail's handle.
    Replaced,
}

/// Is it the same file? Two ids decide when there are two. Otherwise the fingerprint: creation times that
/// are both known and differ, or heads of which neither is a prefix of the other (a file that was short
/// when seen has grown since), say "another file".
pub fn same_file(held: &Identity, now: &Identity) -> bool {
    if let (Some(a), Some(b)) = (held.id, now.id) {
        return a == b;
    }
    if let (Some(a), Some(b)) = (held.created, now.created) {
        if a != b {
            return false;
        }
    }
    let n = held.head.len().min(now.head.len());
    held.head[..n] == now.head[..n]
}

/// The decision. `delete_pending`: the held handle is of a file that was deleted (Windows).
pub fn judge(held: &Identity, delete_pending: bool, path: &Seen) -> Verdict {
    if delete_pending {
        return Verdict::Replaced;
    }
    match path {
        Seen::File(now) if !same_file(held, now) => Verdict::Replaced,
        _ => Verdict::Keep,
    }
}

/// How the tail asks the operating system who a file is.
pub trait Identify {
    /// Of an open handle.
    fn of_handle(&self, file: &File) -> io::Result<Identity>;
    /// Of what the path names now (the path is followed, as `open` follows it).
    fn of_path(&self, path: &str) -> io::Result<Identity>;
    /// Whether the file under the handle was deleted and waits for its last handle (Windows).
    fn delete_pending(&self, file: &File) -> bool;
    /// Whether the file under the handle was deleted the CLASSIC way (delete on close) and still has its
    /// own name: it waits for its last handle with the name in place, and nobody can create that name again
    /// until the handle closes (S4c-4). A file deleted with POSIX semantics, or replaced by a rename over it,
    /// has lost its name already: the answer is false for it. Only Windows says true.
    fn own_name_held(&self, _file: &File) -> bool {
        false
    }
}

/// Whether `path`, as `GetFinalPathNameByHandle` gives it for a handle, is the place where NTFS keeps a file
/// that was deleted with POSIX semantics (or replaced by a rename over it) while handles are open on it:
/// `\\?\C:\$Extend\$Deleted\<id>`. Such a file has no name any more. Plain logic, so Linux tests it.
#[cfg(any(windows, test))]
pub fn names_a_deleted_file(path: &str) -> bool {
    path.to_ascii_lowercase().contains("\\$extend\\$deleted\\")
}

/// The system's own.
pub struct Native;

/// One look at the held file and the path. `held` is refreshed from the handle when it is a fingerprint
/// (the head of a short file grows): the identities with an id are fixed for life and are not asked again.
pub fn check<P: Identify>(probe: &P, file: &File, held: &mut Identity, path: &str) -> Verdict {
    if held.id.is_none() {
        if let Ok(now) = probe.of_handle(file) {
            *held = now;
        }
    }
    let pending = probe.delete_pending(file);
    judge(held, pending, &Seen::of(probe.of_path(path)))
}

/// Open `path` for the tail: a regular file, read only, in a way that never blocks and that lets a rotator
/// rename or delete it. Returns the open file and its identity.
pub fn open_regular(path: &str) -> io::Result<(File, Identity)> {
    let file = open_for_tail(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let id = Native.of_handle(&file)?;
    Ok((file, id))
}

#[cfg(unix)]
fn open_for_tail(path: &str) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    // O_NONBLOCK: opening a FIFO that has no writer would block the worker; the type is checked
    // on the open file, so that a swap between a check and the open changes nothing
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
}

#[cfg(windows)]
fn open_for_tail(path: &str) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(win::SHARE_ALL)
        .open(path)
}

#[cfg(not(any(unix, windows)))]
fn open_for_tail(path: &str) -> io::Result<File> {
    File::open(path)
}

#[cfg(unix)]
impl Identify for Native {
    fn of_handle(&self, file: &File) -> io::Result<Identity> {
        use std::os::unix::fs::MetadataExt;
        Ok(Identity::inode(file.metadata()?.ino()))
    }

    fn of_path(&self, path: &str) -> io::Result<Identity> {
        use std::os::unix::fs::MetadataExt;
        Ok(Identity::inode(std::fs::metadata(path)?.ino()))
    }

    fn delete_pending(&self, _file: &File) -> bool {
        false
    }
}

#[cfg(windows)]
impl Identify for Native {
    fn of_handle(&self, file: &File) -> io::Result<Identity> {
        let mut id = win::identity_of(file)?;
        if id.id.is_none() {
            id.head = win::head_of(file);
        }
        Ok(id)
    }

    fn of_path(&self, path: &str) -> io::Result<Identity> {
        use std::os::windows::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(win::SHARE_ALL)
            .open(path)?;
        let mut id = win::identity_of(&file)?;
        if id.id.is_none() {
            id.head = win::head_of(&file);
        }
        Ok(id)
    }

    fn delete_pending(&self, file: &File) -> bool {
        win::delete_pending(file)
    }

    fn own_name_held(&self, file: &File) -> bool {
        win::delete_pending(file)
            && win::final_path(file).is_some_and(|p| !names_a_deleted_file(&p))
    }
}

#[cfg(not(any(unix, windows)))]
impl Identify for Native {
    fn of_handle(&self, _file: &File) -> io::Result<Identity> {
        Ok(Identity::default())
    }

    fn of_path(&self, _path: &str) -> io::Result<Identity> {
        Ok(Identity::default())
    }

    fn delete_pending(&self, _file: &File) -> bool {
        false
    }
}

#[cfg(windows)]
pub mod win {
    use std::fs::File;
    use std::io::{self, Seek, SeekFrom};
    use std::os::windows::fs::FileExt;
    use std::os::windows::io::AsRawHandle;

    use winapi::um::fileapi::{
        GetFileInformationByHandle, GetFinalPathNameByHandleW, BY_HANDLE_FILE_INFORMATION,
        FILE_STANDARD_INFO,
    };
    use winapi::um::minwinbase::FileStandardInfo;
    use winapi::um::winbase::GetFileInformationByHandleEx;

    use super::{Identity, HEAD_BYTES};

    /// `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`.
    pub const SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;

    /// The volume serial number, the file index and the creation time of the file under a handle.
    pub fn identity_of(file: &File) -> io::Result<Identity> {
        // SAFETY: `info` is plain data that the call fills; the handle is open for as long as `file` is
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle().cast(), &mut info) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
        let created = (u64::from(info.ftCreationTime.dwHighDateTime) << 32)
            | u64::from(info.ftCreationTime.dwLowDateTime);
        Ok(Identity {
            id: (index != 0).then(|| (u64::from(info.dwVolumeSerialNumber), index)),
            created: Some(created),
            head: Vec::new(),
        })
    }

    /// Whether the file under the handle is deleted and only waits for its last handle to close.
    pub fn delete_pending(file: &File) -> bool {
        // SAFETY: as above; the buffer is a FILE_STANDARD_INFO and its size is passed
        let mut info: FILE_STANDARD_INFO = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle().cast(),
                FileStandardInfo,
                (&mut info as *mut FILE_STANDARD_INFO).cast(),
                std::mem::size_of::<FILE_STANDARD_INFO>() as u32,
            )
        };
        ok != 0 && info.DeletePending != 0
    }

    /// The path the file under the handle has now (`GetFinalPathNameByHandleW`, DOS volume name): the real
    /// name of a file that waits for its handle after a classic delete, `\\?\C:\$Extend\$Deleted\<id>` for
    /// one that was deleted with POSIX semantics. `None` when the system cannot say.
    pub fn final_path(file: &File) -> Option<String> {
        let mut buf = vec![0u16; 512];
        for _ in 0..2 {
            // SAFETY: the buffer and its length in UTF-16 units are passed; the handle is open
            let n = unsafe {
                GetFinalPathNameByHandleW(
                    file.as_raw_handle().cast(),
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    0,
                )
            } as usize;
            if n == 0 {
                return None;
            }
            if n < buf.len() {
                return Some(String::from_utf16_lossy(&buf[..n]));
            }
            // too small: `n` is the size needed, with the terminator
            buf = vec![0u16; n + 1];
        }
        None
    }

    /// The first bytes of the file, read without moving the position of the handle (a positional read on
    /// Windows moves it, so it is put back).
    pub fn head_of(file: &File) -> Vec<u8> {
        let mut buf = [0u8; HEAD_BYTES];
        let mut handle = file;
        let pos = handle.stream_position().unwrap_or(0);
        let n = file.seek_read(&mut buf, 0).unwrap_or(0);
        let _ = handle.seek(SeekFrom::Start(pos));
        buf[..n].to_vec()
    }
}
