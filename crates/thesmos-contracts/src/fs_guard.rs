#![forbid(unsafe_code)]

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

use crate::bytes_to_hex;

static TEMP_NONCE: AtomicU64 = AtomicU64::new(1);
const MAX_LOCK_RETRIES: usize = 32;
const MAX_TEMP_CREATE_RETRIES: usize = 32;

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

/// Advisory `flock` pinned to the canonical parent directory FD (`O_DIRECTORY | O_NOFOLLOW`).
/// Because the lock targets the containing directory inode rather than a sibling `.lock` file,
/// unlinking or symlink-flipping `<state>.lock` cannot split the lock domain across contenders.
#[derive(Debug)]
pub struct ParentDirLock {
    dir_file: File,
}

impl ParentDirLock {
    pub fn acquire_exclusive(state_path: &Path) -> io::Result<Self> {
        Self::acquire(state_path, true)
    }

    pub fn acquire_shared(state_path: &Path) -> io::Result<Self> {
        Self::acquire(state_path, false)
    }

    pub fn sync_dir(&self) -> io::Result<()> {
        self.dir_file.sync_all()
    }

    fn acquire(state_path: &Path, exclusive: bool) -> io::Result<Self> {
        let dir = parent_dir_for(state_path);
        for _ in 0..MAX_LOCK_RETRIES {
            let dir_file = open_dir_nofollow(dir)?;
            if exclusive {
                dir_file.lock()?;
            } else {
                dir_file.lock_shared()?;
            }
            if verify_same_dir_inode(&dir_file, dir)? {
                return Ok(Self { dir_file });
            }
        }
        Err(io::Error::other(format!(
            "parent directory '{}' changed repeatedly while acquiring lock",
            dir.display()
        )))
    }
}

pub fn parent_dir_for(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Ensures the parent directory exists and is a real directory (not a symlink).
pub fn ensure_parent_dir_exists(state_path: &Path) -> io::Result<()> {
    let parent = parent_dir_for(state_path);
    if parent == Path::new(".") {
        return Ok(());
    }
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "refusing to use symlinked or non-directory state parent '{}'",
                        parent.display()
                    ),
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => fs::create_dir_all(parent),
        Err(e) => Err(e),
    }
}

/// Checks `path` via `lstat` (`symlink_metadata`) without following symlinks.
/// Returns `Ok(None)` if absent, `Ok(Some(meta))` if a regular file, and fails closed on symlinks or non-regular files.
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
            Ok(Some(meta))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Opens an existing regular state file for reading with `O_NOFOLLOW` and verifies inode stability.
pub fn open_regular_read_nofollow(path: &Path) -> io::Result<File> {
    let meta = inspect_regular_file_nofollow(path)?.ok_or_else(|| {
        io::Error::new(
            ErrorKind::NotFound,
            format!("state file '{}' does not exist", path.display()),
        )
    })?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    let fd_meta = file.metadata()?;
    if !fd_meta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("opened state path '{}' is not a regular file", path.display()),
        ));
    }
    if FileIdentity::from_metadata(&fd_meta).dev != FileIdentity::from_metadata(&meta).dev
        || FileIdentity::from_metadata(&fd_meta).ino != FileIdentity::from_metadata(&meta).ino
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("state file '{}' changed inode during open", path.display()),
        ));
    }
    Ok(file)
}

/// Opens or creates a regular state file for appending with `O_NOFOLLOW` and mode `0o600`.
/// Returns `(file, created_new)` so callers can `sync_dir()` on initial file creation.
pub fn open_regular_append_nofollow(path: &Path) -> io::Result<(File, bool)> {
    let existed = inspect_regular_file_nofollow(path)?;
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    let fd_meta = file.metadata()?;
    if !fd_meta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("opened state path '{}' is not a regular file", path.display()),
        ));
    }
    if let Some(prev) = existed {
        let prev_id = FileIdentity::from_metadata(&prev);
        let cur_id = FileIdentity::from_metadata(&fd_meta);
        if cur_id.dev != prev_id.dev || cur_id.ino != prev_id.ino {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("state file '{}' changed inode during append open", path.display()),
            ));
        }
        Ok((file, false))
    } else {
        Ok((file, true))
    }
}

/// Atomically rewrites an existing regular state file using a CSPRNG-suffixed `O_EXCL | O_NOFOLLOW`
/// temp file (`0o600`), `sync_all()` on the temp file, symlink/inode re-check on `target_path`,
/// atomic `rename`, and parent-directory `fsync`.
pub fn atomic_rewrite_regular_file(
    lock: &ParentDirLock,
    target_path: &Path,
    contents: &[u8],
) -> io::Result<FileIdentity> {
    let orig_meta = inspect_regular_file_nofollow(target_path)?.ok_or_else(|| {
        io::Error::new(
            ErrorKind::NotFound,
            format!("cannot rewrite missing state file '{}'", target_path.display()),
        )
    })?;
    let orig_id = FileIdentity::from_metadata(&orig_meta);
    let parent = parent_dir_for(target_path);
    let base_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state");

    let (tmp_path, mut tmp_file) = create_exclusive_temp_file(parent, base_name)?;
    let write_res: io::Result<FileIdentity> = (|| {
        tmp_file.write_all(contents)?;
        tmp_file.sync_all()?;
        let new_id = FileIdentity::from_metadata(&tmp_file.metadata()?);
        drop(tmp_file);

        let cur_meta = inspect_regular_file_nofollow(target_path)?.ok_or_else(|| {
            io::Error::new(
                ErrorKind::NotFound,
                format!("target state file '{}' disappeared before rename", target_path.display()),
            )
        })?;
        let cur_id = FileIdentity::from_metadata(&cur_meta);
        if cur_id.dev != orig_id.dev || cur_id.ino != orig_id.ino {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("target state file '{}' changed inode before rename", target_path.display()),
            ));
        }
        fs::rename(&tmp_path, target_path)?;
        lock.sync_dir()?;
        Ok(new_id)
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn create_exclusive_temp_file(
    parent: &Path,
    base_name: &str,
) -> io::Result<(std::path::PathBuf, File)> {
    for _ in 0..MAX_TEMP_CREATE_RETRIES {
        let suffix = random_temp_suffix(base_name);
        let candidate = parent.join(format!(".{base_name}.{suffix}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        match opts.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        ErrorKind::AlreadyExists,
        "failed to create unique temporary rewrite file after retries",
    ))
}

fn random_temp_suffix(base_name: &str) -> String {
    let mut os_entropy = [0u8; 16];
    let _ = File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut os_entropy));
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
    bytes_to_hex(&digest.as_bytes()[..16])
}

#[cfg(unix)]
fn open_dir_nofollow(dir: &Path) -> io::Result<File> {
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("refusing to lock symlinked or non-directory path '{}'", dir.display()),
        ));
    }
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
}

#[cfg(not(unix))]
fn open_dir_nofollow(dir: &Path) -> io::Result<File> {
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("refusing to lock symlinked or non-directory path '{}'", dir.display()),
        ));
    }
    File::open(dir)
}

#[cfg(unix)]
fn verify_same_dir_inode(dir_file: &File, dir: &Path) -> io::Result<bool> {
    let fd_meta = dir_file.metadata()?;
    let path_meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if path_meta.file_type().is_symlink() || !path_meta.file_type().is_dir() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("parent directory '{}' became symlink or non-directory", dir.display()),
        ));
    }
    Ok(fd_meta.dev() == path_meta.dev() && fd_meta.ino() == path_meta.ino())
}

#[cfg(not(unix))]
fn verify_same_dir_inode(_dir_file: &File, dir: &Path) -> io::Result<bool> {
    let path_meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    Ok(!path_meta.file_type().is_symlink() && path_meta.file_type().is_dir())
}
