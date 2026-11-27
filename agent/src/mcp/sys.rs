//! The system calls of the file engine (VEZHA-25 A2), Linux only. Every `unsafe` block of the module
//! is here, each a thin wrapper over one libc call with the errno returned as a value.
//!
//! The central call is `openat2(2)` with `RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`:
//! the KERNEL refuses, atomically while it walks the path, any `..` or absolute symlink that leaves the
//! directory the walk started from, any `/proc` magic link and any mount point crossing. There is no
//! window between a check and the open, which is what makes the symlink-swap race harmless. A kernel
//! without `openat2` (before Linux 5.6, or a seccomp profile that hides it) is NOT served: the
//! component-by-component walk cannot see a same-device bind mount (QA-F2), so the feature answers
//! `unsupported_platform` there ([`openat2_supported`]); the walk lives on only for the tests.

use std::ffi::CStr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// An errno value.
pub type Errno = i32;

pub const RESOLVE_NO_XDEV: u64 = 0x01;
pub const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
pub const RESOLVE_BENEATH: u64 = 0x08;

/// How often `openat2` is retried on `EAGAIN` (a concurrent rename on the host).
const OPENAT2_RETRIES: usize = 200;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

pub fn last_errno() -> Errno {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

fn cvt(ret: libc::c_int) -> Result<libc::c_int, Errno> {
    if ret < 0 {
        Err(last_errno())
    } else {
        Ok(ret)
    }
}

/// `open(path, flags)` for an absolute path (the root of a walk). `O_CLOEXEC` is always added.
pub fn open_abs(path: &CStr, flags: i32) -> Result<OwnedFd, Errno> {
    // SAFETY: `path` is a valid NUL-terminated string for the duration of the call.
    let fd = cvt(unsafe { libc::open(path.as_ptr(), flags | libc::O_CLOEXEC) })?;
    // SAFETY: `fd` is a fresh descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// `openat(dirfd, name, flags)`; `O_CLOEXEC` is always added. (The component walk: tests only.)
#[cfg(test)]
pub fn openat(dirfd: RawFd, name: &CStr, flags: i32) -> Result<OwnedFd, Errno> {
    // SAFETY: valid descriptor and NUL-terminated string for the duration of the call.
    let fd = cvt(unsafe { libc::openat(dirfd, name.as_ptr(), flags | libc::O_CLOEXEC) })?;
    // SAFETY: a fresh descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// `openat2` with the given RESOLVE bits; `Err(ENOSYS)` when the kernel does not have it.
pub fn openat2(dirfd: RawFd, path: &CStr, flags: i32, resolve: u64) -> Result<OwnedFd, Errno> {
    let how = OpenHow {
        flags: (flags | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve,
    };
    // `RESOLVE_BENEATH` can fail with `EAGAIN` when the kernel sees ANY rename or mount change on the
    // system while it walks (a global sequence counter, openat2(2): "the caller should retry"): a
    // busy host must not turn a legitimate read into an error, so the call is retried a bounded
    // number of times (found by the planted-failure runs, where a test raced a renaming thread).
    for _attempt in 0..OPENAT2_RETRIES {
        // SAFETY: `how` outlives the call and its size is passed; `path` is NUL-terminated.
        let ret = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                dirfd,
                path.as_ptr(),
                &how as *const OpenHow,
                std::mem::size_of::<OpenHow>(),
            )
        };
        if ret >= 0 {
            // SAFETY: a fresh descriptor returned by the kernel.
            return Ok(unsafe { OwnedFd::from_raw_fd(ret as RawFd) });
        }
        let errno = last_errno();
        if errno != libc::EAGAIN {
            return Err(errno);
        }
    }
    Err(libc::EAGAIN)
}

/// The kernel has `openat2(2)` and the process may call it: probed ONCE (a seccomp profile of an old
/// container runtime answers `ENOSYS` or `EPERM`). Without it the file engine is not served at all.
pub fn openat2_supported() -> bool {
    static SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        let Ok(root) = open_abs(c"/", libc::O_PATH | libc::O_DIRECTORY) else {
            return false;
        };
        match openat2(
            root.as_raw_fd(),
            c".",
            libc::O_PATH | libc::O_DIRECTORY,
            RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV,
        ) {
            Ok(_) => true,
            Err(errno) => !matches!(
                errno,
                libc::ENOSYS | libc::EPERM | libc::EACCES | libc::EINVAL | libc::EOPNOTSUPP
            ),
        }
    })
}

/// Opens the object an `O_PATH` descriptor refers to for reading, through `/proc/self/fd/N` (the same
/// inode, never a path walked again). `O_NONBLOCK` so that nothing waits.
pub fn reopen_read(fd: RawFd) -> Result<OwnedFd, Errno> {
    let link = format!("/proc/self/fd/{fd}\0");
    let link = CStr::from_bytes_with_nul(link.as_bytes()).map_err(|_| libc::EINVAL)?;
    open_abs(link, libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY)
}

pub fn fstat(fd: RawFd) -> Result<libc::stat, Errno> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `st` is a valid out-pointer.
    cvt(unsafe { libc::fstat(fd, st.as_mut_ptr()) })?;
    // SAFETY: fstat succeeded and filled it.
    Ok(unsafe { st.assume_init() })
}

/// `fstatat(dirfd, name, AT_SYMLINK_NOFOLLOW)`: the entry itself, a final symlink is not followed.
pub fn lstat_at(dirfd: RawFd, name: &CStr) -> Result<libc::stat, Errno> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: valid pointers for the duration of the call.
    cvt(unsafe {
        libc::fstatat(
            dirfd,
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    })?;
    // SAFETY: fstatat succeeded and filled it.
    Ok(unsafe { st.assume_init() })
}

/// `stat(path)` (follows symlinks): used for the protected-file identity table only.
pub fn stat_path(path: &CStr) -> Result<libc::stat, Errno> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: valid pointers for the duration of the call.
    cvt(unsafe { libc::stat(path.as_ptr(), st.as_mut_ptr()) })?;
    // SAFETY: stat succeeded and filled it.
    Ok(unsafe { st.assume_init() })
}

/// The file system type (`f_type`) of the descriptor.
pub fn fs_type(fd: RawFd) -> Result<i64, Errno> {
    #[cfg(test)]
    if let Some(forced) = FS_TYPE_OVERRIDE.with(std::cell::Cell::get) {
        return Ok(forced);
    }
    let mut st = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: `st` is a valid out-pointer.
    cvt(unsafe { libc::fstatfs(fd, st.as_mut_ptr()) })?;
    // SAFETY: fstatfs succeeded and filled it.
    // `f_type` is 32 bits wide on some targets: the cast is needed there
    #[allow(clippy::unnecessary_cast)]
    let f_type = unsafe { st.assume_init() }.f_type as i64;
    Ok(f_type)
}

/// Pseudo file systems whose files lie about their size, block, or expose the kernel: refused.
pub fn is_special_fs(f_type: i64) -> bool {
    const PROC: i64 = 0x9fa0;
    const SYSFS: i64 = 0x6265_6572;
    // devtmpfs reports the tmpfs magic: /dev is refused by the path rule, not here
    const CGROUP: i64 = 0x27e0eb;
    const CGROUP2: i64 = 0x6367_7270;
    const DEBUGFS: i64 = 0x6462_6720;
    const TRACEFS: i64 = 0x7472_6163;
    const SECURITYFS: i64 = 0x7365_6375;
    const SELINUX: i64 = 0xf97c_ff8c;
    const PSTORE: i64 = 0x6165_676c;
    const BPF: i64 = 0xcafe_4a11;
    const BINFMT: i64 = 0x4249_4e4d;
    const FUSECTL: i64 = 0x6573_5543;
    const CONFIGFS: i64 = 0x6265_6570;
    const EFIVARFS: i64 = 0xde5e_81e4;
    // `f_type` is a signed 32-bit value on some targets: compare the low 32 bits
    let low = f_type & 0xffff_ffff;
    [
        PROC, SYSFS, CGROUP, CGROUP2, DEBUGFS, TRACEFS, SECURITYFS, SELINUX, PSTORE, BPF, BINFMT,
        FUSECTL, CONFIGFS, EFIVARFS,
    ]
    .contains(&low)
}

/// Case-insensitive file systems (TL review F2, owner decision D2): the kernel folds names by itself
/// there (Unicode folding included), so a name that the deny-list does not match LEXICALLY can still
/// reach a denied file (`.ſsh`, `id_rſa`), and the "resolved path" second line of defence may show the
/// spelling of the request. They are refused (`case_insensitive_fs`); such a mount needs its own
/// explicit decision. `vfat` reports the msdos magic. `ntfs-3g` and `exfat-fuse` run as FUSE and report
/// the FUSE magic like every other FUSE mount: they cannot be told apart here (owner note in
/// `TESTING.md`).
pub fn is_case_insensitive_fs(f_type: i64) -> bool {
    const MSDOS: i64 = 0x4d44;
    const EXFAT: i64 = 0x2011_bab0;
    const NTFS_SB: i64 = 0x5346_544e;
    const NTFS3: i64 = 0x7366_746e;
    let low = f_type & 0xffff_ffff;
    [MSDOS, EXFAT, NTFS_SB, NTFS3].contains(&low)
}

/// `FS_CASEFOLD_FL` of `FS_IOC_GETFLAGS`: an ext4 or f2fs directory with the casefold attribute.
pub const FS_CASEFOLD_FL: u32 = 0x4000_0000;

/// `FS_IOC_GETFLAGS` = `_IOR('f', 1, long)` (the generic ioctl layout of x86, arm and riscv).
const FS_IOC_GETFLAGS: u64 =
    (2u64 << 30) | ((std::mem::size_of::<libc::c_long>() as u64) << 16) | (0x66 << 8) | 1;

/// The flags word has the casefold bit (pure).
pub fn flags_say_casefold(flags: u32) -> bool {
    flags & FS_CASEFOLD_FL != 0
}

#[cfg(test)]
thread_local! {
    /// Tests: the `fstatfs` magic every descriptor of this thread reports (`None`: the real one).
    pub static FS_TYPE_OVERRIDE: std::cell::Cell<Option<i64>> = const { std::cell::Cell::new(None) };
    /// Tests: the casefold answer for every directory of this thread (`None`: ask the kernel).
    pub static CASEFOLD_OVERRIDE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    /// Tests: the mount id every descriptor of this thread reports (`None`: the real one;
    /// `Some(None)`: the kernel has no `STATX_MNT_ID`).
    pub static MNT_ID_OVERRIDE: std::cell::Cell<Option<Option<u64>>> = const { std::cell::Cell::new(None) };
    /// Tests: whether `/proc` is mounted (`None`: look).
    pub static PROC_OVERRIDE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// The directory behind `fd` is case-folding (`FS_CASEFOLD_FL`, ext4 and f2fs with the casefold
/// feature): asked of a directory descriptor that is not `O_PATH`. A kernel or file system that does not
/// know the ioctl has no casefold directories.
pub fn is_casefold_dir(fd: RawFd) -> Result<bool, Errno> {
    #[cfg(test)]
    if let Some(forced) = CASEFOLD_OVERRIDE.with(std::cell::Cell::get) {
        return Ok(forced);
    }
    // the kernel writes an `int`; a `long`-sized buffer keeps the `_IOR` size honest
    let mut flags = [0u32; 2];
    // SAFETY: `flags` is a valid writable buffer, at least as large as the ioctl's argument.
    let ret = unsafe { libc::ioctl(fd, FS_IOC_GETFLAGS as _, flags.as_mut_ptr()) };
    if ret < 0 {
        return match last_errno() {
            libc::ENOTTY | libc::EOPNOTSUPP | libc::EINVAL | libc::ENOSYS => Ok(false),
            errno => Err(errno),
        };
    }
    Ok(flags_say_casefold(flags[0]))
}

/// File systems whose inode numbers and device numbers are NOT stable over time (TL review F5, owner
/// decision D4): FUSE without `use_ino` (sshfs, rclone, s3fs), NFS, an autofs mount, CIFS and SMB2/3.
/// A root there is pinned by its real path (and mount id, where the kernel tells it), not by
/// `(st_dev, st_ino)`: a re-lookup must not read as "the root changed". overlayfs, ext4, xfs, btrfs,
/// tmpfs and the rest keep `(device, inode)`.
pub fn has_stable_inode_numbers(f_type: i64) -> bool {
    const FUSE: i64 = 0x6573_5546;
    const NFS: i64 = 0x6969;
    const AUTOFS: i64 = 0x0187;
    const CIFS: i64 = 0xff53_4d42;
    const SMB2: i64 = 0xfe53_4d42;
    let low = f_type & 0xffff_ffff;
    ![FUSE, NFS, AUTOFS, CIFS, SMB2].contains(&low)
}

/// The mount id of the descriptor's mount (`statx` with `STATX_MNT_ID`, Linux >= 5.8); `None` when the
/// kernel does not report it.
pub fn mount_id(fd: RawFd) -> Option<u64> {
    #[cfg(test)]
    if let Some(forced) = MNT_ID_OVERRIDE.with(std::cell::Cell::get) {
        return forced;
    }
    const STATX_MNT_ID: u32 = 0x0000_1000;
    let mut stx = std::mem::MaybeUninit::<libc::statx>::zeroed();
    // SAFETY: valid out-pointer and NUL-terminated empty path; `AT_EMPTY_PATH` asks about `fd` itself.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_statx,
            fd,
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            STATX_MNT_ID,
            stx.as_mut_ptr(),
        )
    };
    if ret < 0 {
        return None;
    }
    // SAFETY: statx succeeded and filled it (zeroed before).
    let stx = unsafe { stx.assume_init() };
    (stx.stx_mask & STATX_MNT_ID != 0).then_some(stx.stx_mnt_id)
}

/// `/proc` is mounted (TL review F4, owner decision D5): every decision after the open reads
/// `/proc/self/fd/N`, so without it nothing can be served. Cheap (one `stat`): asked at the start and
/// for every request.
pub fn proc_available() -> bool {
    #[cfg(test)]
    if let Some(forced) = PROC_OVERRIDE.with(std::cell::Cell::get) {
        return forced;
    }
    std::fs::metadata("/proc/self").is_ok()
}

/// The path the kernel reports for an open descriptor (`/proc/self/fd/N`). `Err` when `/proc` is not
/// mounted: the engine refuses rather than skip the check.
pub fn fd_path(fd: RawFd) -> Result<Vec<u8>, Errno> {
    let link = format!("/proc/self/fd/{fd}\0");
    let link = CStr::from_bytes_with_nul(link.as_bytes()).map_err(|_| libc::EINVAL)?;
    let mut buf = vec![0u8; 8192];
    // SAFETY: `buf` is a valid writable buffer of the given length.
    let n = unsafe { libc::readlink(link.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        return Err(last_errno());
    }
    let n = n as usize;
    if n >= buf.len() {
        return Err(libc::ENAMETOOLONG);
    }
    buf.truncate(n);
    Ok(buf)
}

/// `pread(fd, buf, offset)`, retried on `EINTR`; returns the number of bytes read (0 = end of file).
pub fn pread(fd: RawFd, buf: &mut [u8], offset: i64) -> Result<usize, Errno> {
    loop {
        // SAFETY: `buf` is a valid writable buffer of the given length.
        let n = unsafe {
            libc::pread(
                fd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                offset as libc::off_t,
            )
        };
        if n >= 0 {
            return Ok(n as usize);
        }
        let errno = last_errno();
        if errno != libc::EINTR {
            return Err(errno);
        }
    }
}

pub fn dup(fd: RawFd) -> Result<OwnedFd, Errno> {
    // SAFETY: plain dup of a descriptor we own; F_DUPFD_CLOEXEC keeps close-on-exec.
    let new = cvt(unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) })?;
    // SAFETY: a fresh descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(new) })
}

/// A directory stream over a descriptor (`fdopendir`); owns the descriptor it was given.
pub struct DirStream {
    dir: *mut libc::DIR,
}

// SAFETY: the stream is used by one thread at a time (it is moved into the blocking job).
unsafe impl Send for DirStream {}

impl DirStream {
    pub fn new(fd: OwnedFd) -> Result<Self, Errno> {
        let raw = fd.as_raw_fd();
        // SAFETY: `raw` is a directory descriptor; on success the stream owns it.
        let dir = unsafe { libc::fdopendir(raw) };
        if dir.is_null() {
            return Err(last_errno());
        }
        std::mem::forget(fd); // now owned by `dir`
        Ok(Self { dir })
    }

    /// The next entry name (never `.` or `..`), `Ok(None)` at the end.
    pub fn next_name(&mut self) -> Result<Option<Vec<u8>>, Errno> {
        loop {
            // SAFETY: errno is thread-local; readdir distinguishes the end from an error by it.
            unsafe { *libc::__errno_location() = 0 };
            // SAFETY: `self.dir` is a live stream.
            let entry = unsafe { libc::readdir(self.dir) };
            if entry.is_null() {
                let errno = last_errno();
                return if errno == 0 { Ok(None) } else { Err(errno) };
            }
            // SAFETY: `d_name` of a returned entry is a NUL-terminated string.
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
            if name == b"." || name == b".." {
                continue;
            }
            return Ok(Some(name.to_vec()));
        }
    }

    pub fn raw_fd(&self) -> RawFd {
        // SAFETY: `self.dir` is a live stream.
        unsafe { libc::dirfd(self.dir) }
    }
}

impl Drop for DirStream {
    fn drop(&mut self) {
        // SAFETY: closes the stream and the descriptor it owns, once.
        unsafe { libc::closedir(self.dir) };
    }
}
