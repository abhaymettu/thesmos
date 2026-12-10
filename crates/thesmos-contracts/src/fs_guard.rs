use std::fs::{self, File, Metadata};
use std::io::{self, ErrorKind, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::ffi::CString;
#[cfg(unix)]
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

use crate::bytes_to_hex;

static TEMP_NONCE: AtomicU64 = AtomicU64::new(1);
const MAX_TEMP_CREATE_RETRIES: usize = 32;

/// Device and inode identity of a pinned state-root directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirIdentity {
    pub dev: u64,
    pub ino: u64,
}

/// Device, inode, and byte-length snapshot used to detect any on-disk mutation or file replacement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    pub dev: u64,
    pub ino: u64,
    pub len: u64,
}

impl FileIdentity {
    pub fn from_metadata(meta: &Metadata) -> Self {
        #[cfg(unix)]
        {
            Self {
                dev: meta.dev(),
                ino: meta.ino(),
                len: meta.len(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                dev: 0,
                ino: 0,
                len: meta.len(),
            }
        }
    }
}

/// Pinned capability handle to a private (`0o700`), symlink-free state-root directory.
///
/// Security boundary:
/// - **Confined-agent / mediator-owned `StateRoot`:** The trusted mediator or service opens or
///   creates a `StateRoot` once (holding an `OwnedFd` opened with
///   `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`) and pins `BudgetPoolManager`, `GrantUsageStore`,
///   and `AttestationLedger` to that FD. All locking (`flock` on a fresh `"."` OFD of `dir_fd`),
///   inspection (`fstatat` / `fstat`), file opening (`openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`),
///   temp-file creation (`O_CREAT | O_EXCL | O_NOFOLLOW`), and atomic replacement (`renameat`)
///   execute strictly relative to `dir_fd` with zero pathname re-resolution. Even if a hostile
///   peer executes `renameat2(RENAME_EXCHANGE)` on the directory path while the `StateRoot` or
///   mediator is live, all operations remain pinned to the original directory inode.
/// - **Same-UID stateless CLI boundary:** When a stateless CLI invocation opens a state file by
///   pathname, `StateRoot` verifies from `/` down that no ancestor is a symlink, no ancestor is
///   group/world-writable without the sticky bit, and the state-root directory itself is owned by
///   `geteuid()` with private `0o700` permissions, then pins the directory FD for the lifetime of
///   the handle. Two independent sequential CLI invocations running as the same UID cannot prevent
///   that same UID from exchanging its own directory between separate process lifetimes; cross-call
///   protection against same-UID directory substitution requires either a mediator-owned `StateRoot`
///   or placing state beneath a non-writable ancestor owned by another UID (such as root).
#[derive(Debug)]
pub struct StateRoot {
    #[cfg(unix)]
    dir_fd: OwnedFd,
    #[cfg(not(unix))]
    dir_path: PathBuf,
    identity: DirIdentity,
}

/// Advisory `flock` lock held on a fresh open file description (`openat(dir_fd, ".")`) of a
/// pinned `StateRoot`. Using a fresh OFD per lock guarantees mutual exclusion across both
/// processes and threads sharing a `StateRoot`, without ever re-resolving any pathname.
#[derive(Debug)]
pub struct StateRootLock {
    lock_file: File,
}

impl StateRootLock {
    pub fn sync_dir(&self) -> io::Result<()> {
        self.lock_file.sync_all()
    }
}

impl StateRoot {
    /// Opens an existing private (`0o700`) state-root directory after validating every ancestor.
    pub fn open(dir: impl AsRef<Path>) -> io::Result<Self> {
        #[cfg(unix)]
        {
            unix_fd::walk_and_open_state_root(dir.as_ref(), false)
        }
        #[cfg(not(unix))]
        {
            let p = dir.as_ref().to_path_buf();
            let meta = fs::symlink_metadata(&p)?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("refusing non-directory state root '{}'", p.display()),
                ));
            }
            Ok(Self {
                dir_path: p,
                identity: DirIdentity { dev: 0, ino: 0 },
            })
        }
    }

    /// Creates (if missing, with mode `0o700`) and opens a pinned private state-root directory.
    pub fn create_private(dir: impl AsRef<Path>) -> io::Result<Self> {
        #[cfg(unix)]
        {
            unix_fd::walk_and_open_state_root(dir.as_ref(), true)
        }
        #[cfg(not(unix))]
        {
            let p = dir.as_ref().to_path_buf();
            fs::create_dir_all(&p)?;
            Self::open(&p)
        }
    }

    /// Splits `state_path` into a validated `(StateRoot, file_name)` pair.
    pub fn open_for_state_path(
        state_path: impl AsRef<Path>,
        create_dir: bool,
    ) -> io::Result<(Self, String)> {
        let state_path = state_path.as_ref();
        let file_name = validate_single_file_name_from_path(state_path)?;
        let parent = parent_dir_for(state_path);
        let root = if create_dir {
            Self::create_private(parent)?
        } else {
            Self::open(parent)?
        };
        Ok((root, file_name))
    }

    /// Duplicates this pinned handle by opening `"."` strictly relative to `self.dir_fd`.
    /// Never re-resolves any pathname; stays pinned to the exact same directory inode across renames.
    pub fn try_clone(&self) -> io::Result<Self> {
        #[cfg(unix)]
        {
            let fd = unix_fd::reopen_dot_dir(self.dir_fd.as_raw_fd())?;
            Ok(Self {
                dir_fd: fd,
                identity: self.identity,
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {
                dir_path: self.dir_path.clone(),
                identity: self.identity,
            })
        }
    }

    pub fn identity(&self) -> DirIdentity {
        self.identity
    }

    #[cfg(unix)]
    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.dir_fd.as_fd()
    }

    /// Acquires an exclusive `flock` on a fresh open file description of this pinned directory.
    pub fn lock_exclusive(&self) -> io::Result<StateRootLock> {
        self.lock_inner(true)
    }

    /// Acquires a shared `flock` on a fresh open file description of this pinned directory.
    pub fn lock_shared(&self) -> io::Result<StateRootLock> {
        self.lock_inner(false)
    }

    fn lock_inner(&self, exclusive: bool) -> io::Result<StateRootLock> {
        #[cfg(unix)]
        {
            let fd = unix_fd::reopen_dot_dir(self.dir_fd.as_raw_fd())?;
            let lock_file = File::from(fd);
            if exclusive {
                lock_file.lock()?;
            } else {
                lock_file.lock_shared()?;
            }
            Ok(StateRootLock { lock_file })
        }
        #[cfg(not(unix))]
        {
            let lock_file = File::open(&self.dir_path)?;
            if exclusive {
                lock_file.lock()?;
            } else {
                lock_file.lock_shared()?;
            }
            Ok(StateRootLock { lock_file })
        }
    }

    /// Inspects `file_name` beneath this pinned root without following symlinks.
    /// Rejects symlinks, non-regular files, and multi-linked files (`st_nlink != 1`).
    pub fn inspect_regular_file(&self, file_name: &str) -> io::Result<Option<FileIdentity>> {
        validate_single_file_name(file_name)?;
        #[cfg(unix)]
        {
            let c_name = to_cstring(file_name)?;
            match unix_fd::fstatat_nofollow(self.dir_fd.as_raw_fd(), &c_name)? {
                Some(st) => Ok(Some(unix_fd::validate_regular_single_link(&st, file_name)?)),
                None => Ok(None),
            }
        }
        #[cfg(not(unix))]
        {
            let p = self.dir_path.join(file_name);
            Ok(inspect_regular_file_nofollow(&p)?.map(|m| FileIdentity::from_metadata(&m)))
        }
    }

    /// Opens an existing regular single-link state file for reading strictly beneath `dir_fd`.
    pub fn open_regular_read(&self, file_name: &str) -> io::Result<(File, FileIdentity)> {
        validate_single_file_name(file_name)?;
        #[cfg(unix)]
        {
            let expected = self.inspect_regular_file(file_name)?.ok_or_else(|| {
                io::Error::new(
                    ErrorKind::NotFound,
                    format!("state file '{file_name}' does not exist"),
                )
            })?;
            let c_name = to_cstring(file_name)?;
            let fd = unix_fd::open_beneath_root_fd(
                self.dir_fd.as_raw_fd(),
                &c_name,
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                0,
                unix_fd::RESOLVE_STRICT_IN_ROOT,
            )?;
            let st = unix_fd::fstat_fd(fd.as_raw_fd())?;
            let actual = unix_fd::validate_regular_single_link(&st, file_name)?;
            if actual.dev != expected.dev || actual.ino != expected.ino {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("state file '{file_name}' changed inode during open"),
                ));
            }
            Ok((File::from(fd), actual))
        }
        #[cfg(not(unix))]
        {
            let p = self.dir_path.join(file_name);
            let f = File::open(&p)?;
            let id = FileIdentity::from_metadata(&f.metadata()?);
            Ok((f, id))
        }
    }

    /// Opens or creates a regular single-link state file (`0o600`) for appending strictly beneath `dir_fd`.
    /// Returns `(file, created_new, identity)`.
    pub fn open_regular_append(&self, file_name: &str) -> io::Result<(File, bool, FileIdentity)> {
        validate_single_file_name(file_name)?;
        #[cfg(unix)]
        {
            let existed = self.inspect_regular_file(file_name)?;
            let c_name = to_cstring(file_name)?;
            let fd = unix_fd::open_beneath_root_fd(
                self.dir_fd.as_raw_fd(),
                &c_name,
                libc::O_WRONLY
                    | libc::O_APPEND
                    | libc::O_CREAT
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK
                    | libc::O_CLOEXEC,
                0o600,
                unix_fd::RESOLVE_STRICT_IN_ROOT,
            )?;
            let st = unix_fd::fstat_fd(fd.as_raw_fd())?;
            let actual = unix_fd::validate_regular_single_link(&st, file_name)?;
            if let Some(prev) = existed {
                if actual.dev != prev.dev || actual.ino != prev.ino {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        format!("state file '{file_name}' changed inode during append open"),
                    ));
                }
                Ok((File::from(fd), false, actual))
            } else {
                Ok((File::from(fd), true, actual))
            }
        }
        #[cfg(not(unix))]
        {
            let p = self.dir_path.join(file_name);
            let existed = p.exists();
            let f = fs::OpenOptions::new().create(true).append(true).open(&p)?;
            let id = FileIdentity::from_metadata(&f.metadata()?);
            Ok((f, !existed, id))
        }
    }

    /// Atomically rewrites an existing regular single-link state file strictly beneath `dir_fd`
    /// using a CSPRNG-suffixed `O_CREAT | O_EXCL | O_NOFOLLOW` temp file (`0o600`), `sync_all()`,
    /// target inode + `st_nlink == 1` re-check, `renameat(dir_fd, ...)`, and `lock.sync_dir()`.
    pub fn atomic_rewrite_regular_file(
        &self,
        lock: &StateRootLock,
        file_name: &str,
        contents: &[u8],
    ) -> io::Result<FileIdentity> {
        validate_single_file_name(file_name)?;
        let orig_id = self.inspect_regular_file(file_name)?.ok_or_else(|| {
            io::Error::new(
                ErrorKind::NotFound,
                format!("cannot rewrite missing state file '{file_name}'"),
            )
        })?;
        #[cfg(unix)]
        {
            let (tmp_name, mut tmp_file) = self.create_exclusive_temp_file(file_name)?;
            let c_tmp = to_cstring(&tmp_name)?;
            let c_target = to_cstring(file_name)?;
            let write_res: io::Result<FileIdentity> = (|| {
                tmp_file.write_all(contents)?;
                tmp_file.sync_all()?;
                let tmp_st = unix_fd::fstat_fd(tmp_file.as_raw_fd())?;
                let new_id = unix_fd::validate_regular_single_link(&tmp_st, &tmp_name)?;
                drop(tmp_file);

                let cur_id = self.inspect_regular_file(file_name)?.ok_or_else(|| {
                    io::Error::new(
                        ErrorKind::NotFound,
                        format!("target state file '{file_name}' disappeared before rename"),
                    )
                })?;
                if cur_id.dev != orig_id.dev || cur_id.ino != orig_id.ino {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        format!("target state file '{file_name}' changed inode before rename"),
                    ));
                }
                unix_fd::renameat_in_dir(self.dir_fd.as_raw_fd(), &c_tmp, &c_target)?;
                lock.sync_dir()?;
                Ok(new_id)
            })();
            if write_res.is_err() {
                let _ = unix_fd::unlinkat_in_dir(self.dir_fd.as_raw_fd(), &c_tmp);
            }
            write_res
        }
        #[cfg(not(unix))]
        {
            let target_path = self.dir_path.join(file_name);
            let suffix = random_temp_suffix(file_name)?;
            let tmp_path = self.dir_path.join(format!(".{file_name}.{suffix}.tmp"));
            let mut tmp_file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            tmp_file.write_all(contents)?;
            tmp_file.sync_all()?;
            let new_id = FileIdentity::from_metadata(&tmp_file.metadata()?);
            drop(tmp_file);
            fs::rename(&tmp_path, &target_path)?;
            lock.sync_dir()?;
            Ok(new_id)
        }
    }

    #[cfg(unix)]
    fn create_exclusive_temp_file(&self, base_name: &str) -> io::Result<(String, File)> {
        for _ in 0..MAX_TEMP_CREATE_RETRIES {
            let suffix = random_temp_suffix(base_name)?;
            let candidate = format!(".{base_name}.{suffix}.tmp");
            let c_cand = to_cstring(&candidate)?;
            match unix_fd::open_beneath_root_fd(
                self.dir_fd.as_raw_fd(),
                &c_cand,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
                unix_fd::RESOLVE_STRICT_IN_ROOT,
            ) {
                Ok(fd) => return Ok((candidate, File::from(fd))),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            ErrorKind::AlreadyExists,
            "failed to create unique temporary rewrite file after retries",
        ))
    }
}

pub fn parent_dir_for(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Checks `path` via `lstat` (`symlink_metadata`) without following symlinks.
/// Fails closed on symlinks, non-regular files, and multi-linked files (`st_nlink != 1`).
pub fn inspect_regular_file_nofollow(path: &Path) -> io::Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("refusing to follow symlinked state file '{}'", path.display()),
                ));
            }
            if !meta.file_type().is_file() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("state path '{}' is not a regular file", path.display()),
                ));
            }
            #[cfg(unix)]
            if meta.nlink() != 1 {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "refusing multi-linked state file '{}' (st_nlink = {}, expected 1)",
                        path.display(),
                        meta.nlink()
                    ),
                ));
            }
            Ok(Some(meta))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Generates a 256-bit (64 lowercase hex char) CSPRNG identifier from the OS random source.
pub fn generate_csprng_hex_256() -> io::Result<String> {
    let mut raw = [0u8; 32];
    fill_csprng_bytes(&mut raw)?;
    Ok(bytes_to_hex(&raw))
}

fn fill_csprng_bytes(buf: &mut [u8]) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        unix_fd::fill_getrandom(buf)
    }
    #[cfg(not(target_os = "linux"))]
    {
        use std::io::Read;
        File::open("/dev/urandom")?.read_exact(buf)
    }
}

fn random_temp_suffix(base_name: &str) -> io::Result<String> {
    let mut os_entropy = [0u8; 16];
    fill_csprng_bytes(&mut os_entropy)?;
    let pid = std::process::id().to_le_bytes();
    let nonce = TEMP_NONCE.fetch_add(1, Ordering::Relaxed).to_le_bytes();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos())
        .to_le_bytes();

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"thesmos.atomic_tmp.v1");
    hasher.update(&os_entropy);
    hasher.update(&pid);
    hasher.update(&nonce);
    hasher.update(&nanos);
    hasher.update(base_name.as_bytes());
    let digest = hasher.finalize();
    Ok(bytes_to_hex(&digest.as_bytes()[..16]))
}

pub fn validate_single_file_name(name: &str) -> io::Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.bytes().any(|b| b == 0)
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("invalid single state file name '{name}'"),
        ));
    }
    Ok(())
}

fn validate_single_file_name_from_path(path: &Path) -> io::Result<String> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            io::Error::new(
                ErrorKind::InvalidInput,
                format!("state path '{}' must end in a UTF-8 file name", path.display()),
            )
        })?;
    validate_single_file_name(name)?;
    Ok(name.to_string())
}

#[cfg(unix)]
fn to_cstring(s: &str) -> io::Result<CString> {
    CString::new(s.as_bytes()).map_err(|_| {
        io::Error::new(
            ErrorKind::InvalidInput,
            "state file name contains interior NUL byte",
        )
    })
}

fn normalize_absolute_components(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let abs = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(dir)
    };
    let mut comps = Vec::new();
    for comp in abs.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "refusing state root path '{}' containing '..' traversal",
                        dir.display()
                    ),
                ));
            }
            Component::Normal(part) => comps.push(PathBuf::from(part)),
            Component::Prefix(_) => {}
        }
    }
    if comps.is_empty() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "refusing filesystem root '/' as a private 0700 state root",
        ));
    }
    Ok(comps)
}

#[cfg(unix)]
mod unix_fd {
    use std::ffi::{CStr, CString, c_void};
    use std::io::{self, ErrorKind};
    use std::mem::{size_of, zeroed};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use super::{DirIdentity, FileIdentity, StateRoot, normalize_absolute_components};

    const RESOLVE_NO_XDEV: u64 = 0x01;
    const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;

    pub(super) const RESOLVE_WALK_ANCESTOR: u64 =
        RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
    pub(super) const RESOLVE_STRICT_IN_ROOT: u64 =
        RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV;

    #[cfg(target_os = "linux")]
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }

    #[cfg(target_os = "linux")]
    pub(super) fn fill_getrandom(buf: &mut [u8]) -> io::Result<()> {
        let mut offset = 0usize;
        while offset < buf.len() {
            // SAFETY: `buf[offset..]` is a valid writable slice and `getrandom` writes at most its length.
            let n = unsafe {
                libc::getrandom(
                    buf.as_mut_ptr().add(offset).cast::<c_void>(),
                    buf.len() - offset,
                    0,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                return Err(io::Error::other("getrandom returned 0 bytes"));
            }
            offset += n as usize;
        }
        Ok(())
    }

    pub(super) fn current_euid() -> libc::uid_t {
        // SAFETY: `geteuid` has no preconditions and always succeeds.
        unsafe { libc::geteuid() }
    }

    pub(super) fn fstat_fd(fd: RawFd) -> io::Result<libc::stat> {
        // SAFETY: `libc::stat` is a POD struct valid when zero-initialized.
        let mut st: libc::stat = unsafe { zeroed() };
        // SAFETY: `fd` is a live open descriptor and `st` points to valid writable storage.
        if unsafe { libc::fstat(fd, &raw mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(st)
    }

    pub(super) fn fstatat_nofollow(dir_fd: RawFd, name: &CStr) -> io::Result<Option<libc::stat>> {
        // SAFETY: `libc::stat` is a POD struct valid when zero-initialized.
        let mut st: libc::stat = unsafe { zeroed() };
        // SAFETY: `dir_fd` is a valid directory FD, `name` is NUL-terminated, and `st` is writable.
        if unsafe { libc::fstatat(dir_fd, name.as_ptr(), &raw mut st, libc::AT_SYMLINK_NOFOLLOW) }
            != 0
        {
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(err);
        }
        Ok(Some(st))
    }

    pub(super) fn open_beneath_root_fd(
        dir_fd: RawFd,
        name: &CStr,
        flags: libc::c_int,
        mode: u64,
        resolve: u64,
    ) -> io::Result<OwnedFd> {
        #[cfg(target_os = "linux")]
        {
            let how = OpenHow {
                flags: (flags | libc::O_CLOEXEC) as u64,
                mode: if (flags & libc::O_CREAT) != 0 { mode } else { 0 },
                resolve,
            };
            // SAFETY: `dir_fd` is a valid directory FD, `name` is NUL-terminated, and `how` matches kernel `open_how`.
            let raw = unsafe {
                libc::syscall(
                    libc::SYS_openat2,
                    dir_fd,
                    name.as_ptr(),
                    (&raw const how).cast::<c_void>(),
                    size_of::<OpenHow>(),
                )
            };
            if raw >= 0 {
                // SAFETY: `raw` is a newly created non-negative file descriptor.
                return Ok(unsafe { OwnedFd::from_raw_fd(raw as libc::c_int) });
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOSYS) {
                return Err(err);
            }
        }
        let _ = resolve;
        // SAFETY: `dir_fd` is a valid directory FD and `name` is NUL-terminated.
        let raw = unsafe {
            libc::openat(
                dir_fd,
                name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode as libc::c_uint,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a newly created non-negative file descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }

    pub(super) fn reopen_dot_dir(dir_fd: RawFd) -> io::Result<OwnedFd> {
        let dot = c".";
        open_beneath_root_fd(
            dir_fd,
            dot,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            0,
            RESOLVE_STRICT_IN_ROOT,
        )
    }

    pub(super) fn renameat_in_dir(dir_fd: RawFd, old_name: &CStr, new_name: &CStr) -> io::Result<()> {
        // SAFETY: `dir_fd` is a valid directory FD and both names are NUL-terminated.
        if unsafe { libc::renameat(dir_fd, old_name.as_ptr(), dir_fd, new_name.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn unlinkat_in_dir(dir_fd: RawFd, name: &CStr) -> io::Result<()> {
        // SAFETY: `dir_fd` is a valid directory FD and `name` is NUL-terminated.
        if unsafe { libc::unlinkat(dir_fd, name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn mkdirat_private(dir_fd: RawFd, name: &CStr) -> io::Result<bool> {
        // SAFETY: `dir_fd` is a valid directory FD and `name` is NUL-terminated.
        if unsafe { libc::mkdirat(dir_fd, name.as_ptr(), 0o700) } == 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        if err.kind() == ErrorKind::AlreadyExists {
            Ok(false)
        } else {
            Err(err)
        }
    }

    fn fchmod_private_dir(fd: RawFd) -> io::Result<()> {
        // SAFETY: `fd` is a valid open directory descriptor.
        if unsafe { libc::fchmod(fd, 0o700) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn open_fs_root() -> io::Result<OwnedFd> {
        let root = c"/";
        // SAFETY: `root` is a valid static NUL-terminated path.
        let raw = unsafe {
            libc::open(
                root.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a newly created non-negative file descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }

    fn validate_ancestor_dir(st: &libc::stat, label: &str, euid: libc::uid_t) -> io::Result<()> {
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("refusing to use symlinked or non-directory state ancestor '{label}'"),
            ));
        }
        if st.st_uid != 0 && st.st_uid != euid {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "refusing state ancestor '{label}' owned by uid {} (expected root or {euid})",
                    st.st_uid
                ),
            ));
        }
        let mode = st.st_mode & 0o7777;
        let group_or_world_writable = (mode & 0o022) != 0;
        let sticky = (mode & 0o1000) != 0;
        if group_or_world_writable && !sticky {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "refusing group/world-writable non-sticky state ancestor '{label}' (mode {:04o})",
                    mode
                ),
            ));
        }
        Ok(())
    }

    fn validate_private_state_root(
        st: &libc::stat,
        dir: &Path,
        euid: libc::uid_t,
    ) -> io::Result<DirIdentity> {
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to use symlinked or non-directory state parent '{}'",
                    dir.display()
                ),
            ));
        }
        if st.st_uid != euid {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "refusing state root '{}' owned by uid {} (expected {euid})",
                    dir.display(),
                    st.st_uid
                ),
            ));
        }
        let perm = st.st_mode & 0o7777;
        if (perm & 0o077) != 0 || (perm & 0o6000) != 0 || (perm & 0o700) != 0o700 {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "refusing non-0700 state root directory '{}' (mode {:04o}; expected private 0700)",
                    dir.display(),
                    perm
                ),
            ));
        }
        Ok(DirIdentity {
            dev: stat_dev_u64(st),
            ino: stat_ino_u64(st),
        })
    }

    fn open_or_mkdir_step(
        cur_fd: RawFd,
        c_comp: &CStr,
        label: &str,
        create_if_missing: bool,
        is_final: bool,
    ) -> io::Result<OwnedFd> {
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        match open_beneath_root_fd(cur_fd, c_comp, flags, 0, RESOLVE_WALK_ANCESTOR) {
            Ok(fd) => Ok(fd),
            Err(e) if create_if_missing && e.kind() == ErrorKind::NotFound => {
                let created = mkdirat_private(cur_fd, c_comp)?;
                let fd = open_beneath_root_fd(cur_fd, c_comp, flags, 0, RESOLVE_WALK_ANCESTOR)
                    .map_err(|err| map_dir_open_err(err, label, is_final))?;
                if created {
                    fchmod_private_dir(fd.as_raw_fd())?;
                }
                Ok(fd)
            }
            Err(e) => Err(map_dir_open_err(e, label, is_final)),
        }
    }

    fn map_dir_open_err(err: io::Error, label: &str, is_final: bool) -> io::Error {
        if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
            let kind_str = if is_final {
                "state parent"
            } else {
                "state ancestor"
            };
            io::Error::new(
                ErrorKind::InvalidInput,
                format!("refusing to use symlinked or non-directory {kind_str} '{label}'"),
            )
        } else {
            err
        }
    }

    pub(super) fn walk_and_open_state_root(
        dir: &Path,
        create_if_missing: bool,
    ) -> io::Result<StateRoot> {
        let comps = normalize_absolute_components(dir)?;
        let euid = current_euid();
        let mut cur_fd = open_fs_root()?;
        let root_st = fstat_fd(cur_fd.as_raw_fd())?;
        validate_ancestor_dir(&root_st, "/", euid)?;

        for comp in &comps[..comps.len() - 1] {
            let c_comp = CString::new(comp.as_os_str().as_bytes()).map_err(|_| {
                io::Error::new(ErrorKind::InvalidInput, "path component contains NUL byte")
            })?;
            let label = comp.to_string_lossy();
            let next_fd =
                open_or_mkdir_step(cur_fd.as_raw_fd(), &c_comp, &label, create_if_missing, false)?;
            let st = fstat_fd(next_fd.as_raw_fd())?;
            validate_ancestor_dir(&st, &label, euid)?;
            cur_fd = next_fd;
        }

        let last = &comps[comps.len() - 1];
        let c_last = CString::new(last.as_os_str().as_bytes()).map_err(|_| {
            io::Error::new(ErrorKind::InvalidInput, "path component contains NUL byte")
        })?;
        let final_label = dir.display().to_string();
        let dir_fd = open_or_mkdir_step(
            cur_fd.as_raw_fd(),
            &c_last,
            &final_label,
            create_if_missing,
            true,
        )?;
        let st = fstat_fd(dir_fd.as_raw_fd())?;
        let identity = validate_private_state_root(&st, dir, euid)?;
        Ok(StateRoot { dir_fd, identity })
    }

    pub(super) fn validate_regular_single_link(
        st: &libc::stat,
        label: &str,
    ) -> io::Result<FileIdentity> {
        let file_type = st.st_mode & libc::S_IFMT;
        if file_type == libc::S_IFLNK {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("refusing to follow symlinked state file '{label}'"),
            ));
        }
        if file_type != libc::S_IFREG {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("state path '{label}' is not a regular file"),
            ));
        }
        if st.st_nlink != 1 {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing multi-linked state file '{label}' (st_nlink = {}, expected 1)",
                    st.st_nlink
                ),
            ));
        }
        Ok(FileIdentity {
            dev: stat_dev_u64(st),
            ino: stat_ino_u64(st),
            len: u64::try_from(st.st_size).unwrap_or(0),
        })
    }

    fn stat_dev_u64(st: &libc::stat) -> u64 {
        #[cfg(target_os = "linux")]
        {
            st.st_dev
        }
        #[cfg(not(target_os = "linux"))]
        {
            u64::try_from(st.st_dev).unwrap_or(0)
        }
    }

    fn stat_ino_u64(st: &libc::stat) -> u64 {
        #[cfg(target_os = "linux")]
        {
            st.st_ino
        }
        #[cfg(not(target_os = "linux"))]
        {
            u64::try_from(st.st_ino).unwrap_or(0)
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn test_rename_exchange(a: &Path, b: &Path) -> io::Result<()> {
        let c_a = CString::new(a.as_os_str().as_bytes()).expect("cstr a");
        let c_b = CString::new(b.as_os_str().as_bytes()).expect("cstr b");
        // SAFETY: `AT_FDCWD` with NUL-terminated paths and `RENAME_EXCHANGE` (2) is a valid Linux syscall.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                c_a.as_ptr(),
                libc::AT_FDCWD,
                c_b.as_ptr(),
                2u32,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    fn unique_tmp_base(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let pid = std::process::id();
        let n = TEMP_NONCE.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("thesmos-fsguard-{tag}-{pid}-{nanos}-{n}"))
    }

    #[test]
    fn state_root_rejects_non_0700_group_writable_and_symlink_ancestors() {
        let base = unique_tmp_base("perms");
        fs::create_dir(&base).expect("mkdir base");
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).expect("chmod base");

        // Non-0700 state root (0755) must fail closed.
        let world_read = base.join("mode-755");
        fs::create_dir(&world_read).expect("mkdir 755");
        fs::set_permissions(&world_read, fs::Permissions::from_mode(0o755)).expect("chmod 755");
        let err = StateRoot::open(&world_read).expect_err("0755 must fail");
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);

        // Group-writable non-sticky ancestor (0775) must fail closed even if leaf is 0700.
        let bad_anc = base.join("bad-anc");
        let good_leaf = bad_anc.join("leaf");
        fs::create_dir(&bad_anc).expect("mkdir bad_anc");
        fs::set_permissions(&bad_anc, fs::Permissions::from_mode(0o775)).expect("chmod 775");
        fs::create_dir(&good_leaf).expect("mkdir leaf");
        fs::set_permissions(&good_leaf, fs::Permissions::from_mode(0o700)).expect("chmod 700");
        let err = StateRoot::open(&good_leaf).expect_err("group-writable ancestor must fail");
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);

        // Symlinked ancestor must fail closed.
        let real_anc = base.join("real-anc");
        fs::create_dir(&real_anc).expect("mkdir real");
        fs::set_permissions(&real_anc, fs::Permissions::from_mode(0o700)).expect("chmod real");
        let real_leaf = real_anc.join("leaf");
        fs::create_dir(&real_leaf).expect("mkdir real leaf");
        fs::set_permissions(&real_leaf, fs::Permissions::from_mode(0o700)).expect("chmod leaf");
        let sym_anc = base.join("sym-anc");
        symlink(&real_anc, &sym_anc).expect("symlink anc");
        let err = StateRoot::open(sym_anc.join("leaf")).expect_err("symlink ancestor must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);

        // `/tmp` itself is 1777 root-owned, not a private 0700 user state root.
        assert!(StateRoot::open("/tmp").is_err());

        // Compliant 0700 root succeeds.
        let ok = StateRoot::create_private(base.join("private-new")).expect("create private");
        let lock = ok.lock_exclusive().expect("lock");
        let (mut f, created, _) = ok.open_regular_append("state.wal").expect("append");
        assert!(created);
        writeln!(f, "ok").expect("write");
        f.sync_all().expect("sync");
        lock.sync_dir().expect("sync dir");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn state_root_rejects_hardlinked_state_file_st_nlink_2() {
        let base = unique_tmp_base("hardlink");
        let root = StateRoot::create_private(&base).expect("create private");
        {
            let lock = root.lock_exclusive().expect("lock");
            let (mut f, _, _) = root.open_regular_append("budget.wal").expect("create wal");
            writeln!(f, "line-1").expect("write");
            f.sync_all().expect("sync");
            lock.sync_dir().expect("sync dir");
        }
        fs::hard_link(base.join("budget.wal"), base.join("victim.wal")).expect("hardlink");
        assert!(root.inspect_regular_file("budget.wal").is_err());
        assert!(root.open_regular_read("budget.wal").is_err());
        assert!(root.open_regular_append("budget.wal").is_err());
        assert!(inspect_regular_file_nofollow(&base.join("budget.wal")).is_err());
        assert_eq!(
            fs::read_to_string(base.join("victim.wal")).expect("read victim"),
            "line-1\n"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn state_root_survives_renameat2_exchange_without_splitting_inode() {
        let base = unique_tmp_base("r3-exchange");
        fs::create_dir(&base).expect("mkdir base");
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).expect("chmod base");
        let state = base.join("state");
        let shadow = base.join("shadow");
        let root = StateRoot::create_private(&state).expect("create state");
        let shadow_root = StateRoot::create_private(&shadow).expect("create shadow");
        {
            let lock = root.lock_exclusive().expect("lock");
            let (mut f, _, _) = root.open_regular_append("ledger.wal").expect("write state");
            writeln!(f, "real-1").expect("write");
            f.sync_all().expect("sync");
            lock.sync_dir().expect("sync dir");
        }
        {
            let lock = shadow_root.lock_exclusive().expect("lock shadow");
            let (mut f, _, _) = shadow_root
                .open_regular_append("ledger.wal")
                .expect("write shadow");
            writeln!(f, "stale-shadow").expect("write");
            f.sync_all().expect("sync");
            lock.sync_dir().expect("sync dir");
        }

        // Atomically exchange `state` and `shadow` via Linux renameat2(RENAME_EXCHANGE).
        unix_fd::test_rename_exchange(&state, &shadow).expect("renameat2 exchange");

        // Pinned `root` MUST still read/write/rewrite the original directory inode, NOT `shadow`.
        let lock = root.lock_exclusive().expect("lock after exchange");
        let (mut rf, _) = root.open_regular_read("ledger.wal").expect("read after exchange");
        let mut s = String::new();
        rf.read_to_string(&mut s).expect("read");
        assert_eq!(s, "real-1\n");
        root.atomic_rewrite_regular_file(&lock, "ledger.wal", b"real-1\nreal-2\n")
            .expect("rewrite after exchange");
        drop(lock);

        // Path `state/ledger.wal` now points to the swapped-in shadow dir (untouched!).
        assert_eq!(
            fs::read_to_string(state.join("ledger.wal")).expect("read swapped state"),
            "stale-shadow\n"
        );
        // Original dir (now at path `shadow/`) received the rewrite cleanly!
        assert_eq!(
            fs::read_to_string(shadow.join("ledger.wal")).expect("read original"),
            "real-1\nreal-2\n"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
