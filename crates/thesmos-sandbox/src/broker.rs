#[cfg(unix)]
use std::io::{Read, Write};
use std::path::PathBuf;
#[cfg(unix)]
use std::path::Path;

#[cfg(unix)]
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

use serde::{Deserialize, Serialize};
use thesmos_contracts::CapabilityGrantV1;

#[cfg(unix)]
use crate::error::SandboxError;

#[cfg(unix)]
const MAX_BROKER_REQUEST_BYTES: usize = 65_536;
#[cfg(unix)]
const MAX_BROKER_RESPONSE_BYTES: usize = 65_536;

/// Kernel-authenticated peer identity retrieved from a connected `AF_UNIX` stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerCredentials {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

/// Capability file descriptor opened beneath a root directory with its `(dev, ino)` identity.
#[cfg(unix)]
#[derive(Debug)]
pub struct OpenedCapabilityFd {
    pub fd: OwnedFd,
    pub dev: u64,
    pub ino: u64,
}

/// Request sent over `AF_UNIX` to `CapabilityFdBroker` to obtain an `openat2`-confined FD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FdBrokerRequest {
    pub rel_path: String,
    pub write: bool,
    #[serde(default)]
    pub child_grant: Option<CapabilityGrantV1>,
}

/// Metadata response returned alongside (or instead of) an `SCM_RIGHTS` capability FD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FdBrokerResponse {
    pub ok: bool,
    #[serde(default)]
    pub dev: Option<u64>,
    #[serde(default)]
    pub ino: Option<u64>,
    #[serde(default)]
    pub error: Option<String>,
}

/// Broker that authenticates `SO_PEERCRED`, checks monotonic grant narrowing, opens files via `openat2`,
/// and transfers the resulting FD via `SCM_RIGHTS`.
#[derive(Debug, Clone)]
pub struct CapabilityFdBroker {
    pub workspace_root: PathBuf,
    pub expected_uid: u32,
    pub allow_write: bool,
    pub parent_grant: Option<CapabilityGrantV1>,
}

/// Returns the current process effective UID (`geteuid`).
#[cfg(unix)]
pub fn current_effective_uid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and always succeeds.
    unsafe { libc::geteuid() }
}

/// Queries kernel-authenticated peer credentials (`SO_PEERCRED` on Linux, `getpeereid` on macOS).
#[cfg(unix)]
pub fn get_peer_credentials(stream: &UnixStream) -> Result<PeerCredentials, SandboxError> {
    unix_impl::get_peer_credentials(stream)
}

/// Opens `rel_path` strictly beneath `root_dir` using Linux `openat2` with
/// `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`.
#[cfg(unix)]
pub fn open_beneath_root(
    root_dir: &Path,
    rel_path: &Path,
    write: bool,
) -> Result<OpenedCapabilityFd, SandboxError> {
    if rel_path.as_os_str().is_empty() || rel_path.is_absolute() {
        return Err(SandboxError::Openat2Rejected(format!(
            "relative path must be non-empty and non-absolute: '{}'",
            rel_path.display()
        )));
    }
    #[cfg(target_os = "linux")]
    {
        linux_openat2::open_beneath_root(root_dir, rel_path, write)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (root_dir, write);
        Err(SandboxError::UnsupportedPlatform(
            "openat2 RESOLVE_BENEATH is only supported on Linux".to_string(),
        ))
    }
}

/// Sends a file descriptor over an `AF_UNIX` stream via `SCM_RIGHTS` accompanied by a non-empty payload.
#[cfg(unix)]
pub fn send_fd_with_payload(
    stream: &UnixStream,
    fd: BorrowedFd<'_>,
    payload: &[u8],
) -> Result<(), SandboxError> {
    unix_impl::send_fd_with_payload(stream, fd, payload)
}

/// Receives a payload and a transferred `SCM_RIGHTS` file descriptor from an `AF_UNIX` stream.
#[cfg(unix)]
pub fn recv_fd_with_payload(
    stream: &UnixStream,
    max_payload: usize,
) -> Result<(Vec<u8>, OwnedFd), SandboxError> {
    let (payload, maybe_fd) = unix_impl::recv_optional_fd_with_payload(stream, max_payload)?;
    let fd = maybe_fd.ok_or_else(|| {
        SandboxError::ScmRightsFailed("expected SCM_RIGHTS file descriptor, received none".to_string())
    })?;
    Ok((payload, fd))
}

#[cfg(unix)]
impl CapabilityFdBroker {
    /// Accepts and handles a single capability-FD request from `listener`.
    pub fn serve_one_fd_request(
        &self,
        listener: &UnixListener,
    ) -> Result<FdBrokerResponse, SandboxError> {
        let (mut stream, _) = listener.accept()?;
        let cred = get_peer_credentials(&stream)?;
        if cred.uid != self.expected_uid || cred.pid <= 0 {
            return Err(SandboxError::PeerCredFailed(format!(
                "peer uid={} pid={} rejected (expected uid={})",
                cred.uid, cred.pid, self.expected_uid
            )));
        }

        let req_bytes = read_line_bounded(&mut stream, MAX_BROKER_REQUEST_BYTES)?;
        let req: FdBrokerRequest = match serde_json::from_slice(&req_bytes) {
            Ok(parsed) => parsed,
            Err(err) => {
                return send_denial(&mut stream, format!("invalid broker request JSON: {err}"));
            }
        };

        if let Err(reason) = self.authorize_request(&req) {
            return send_denial(&mut stream, reason);
        }

        match open_beneath_root(&self.workspace_root, Path::new(&req.rel_path), req.write) {
            Ok(opened) => {
                let resp = FdBrokerResponse {
                    ok: true,
                    dev: Some(opened.dev),
                    ino: Some(opened.ino),
                    error: None,
                };
                let payload = serde_json::to_vec(&resp).map_err(|e| {
                    SandboxError::ScmRightsFailed(format!("failed to encode broker response: {e}"))
                })?;
                send_fd_with_payload(&stream, opened.fd.as_fd(), &payload)?;
                Ok(resp)
            }
            Err(err) => send_denial(&mut stream, err.to_string()),
        }
    }

    fn authorize_request(&self, req: &FdBrokerRequest) -> Result<(), String> {
        if req.write && !self.allow_write {
            return Err("write access denied by broker policy".to_string());
        }
        if let Some(parent_grant) = &self.parent_grant {
            let child_grant = req
                .child_grant
                .as_ref()
                .ok_or_else(|| "missing child capability grant required by broker".to_string())?;
            parent_grant
                .narrow(child_grant)
                .map_err(|e| format!("monotonic grant narrowing rejected: {e}"))?;
        }
        Ok(())
    }
}

/// Connects to a `CapabilityFdBroker` socket, submits `request`, and receives the response + optional FD.
#[cfg(unix)]
pub fn request_brokered_fd(
    socket_path: &Path,
    request: &FdBrokerRequest,
) -> Result<(FdBrokerResponse, Option<OwnedFd>), SandboxError> {
    let mut stream = UnixStream::connect(socket_path)?;
    let mut encoded = serde_json::to_vec(request).map_err(|e| {
        SandboxError::ScmRightsFailed(format!("failed to serialize broker request: {e}"))
    })?;
    encoded.push(b'\n');
    stream.write_all(&encoded)?;
    stream.flush()?;

    let (payload, fd) = unix_impl::recv_optional_fd_with_payload(&stream, MAX_BROKER_RESPONSE_BYTES)?;
    let resp: FdBrokerResponse = serde_json::from_slice(&payload).map_err(|e| {
        SandboxError::ScmRightsFailed(format!("failed to decode broker response JSON: {e}"))
    })?;
    if resp.ok && fd.is_none() {
        return Err(SandboxError::ScmRightsFailed(
            "broker reported ok=true without attaching SCM_RIGHTS descriptor".to_string(),
        ));
    }
    Ok((resp, fd))
}

#[cfg(unix)]
fn send_denial(stream: &mut UnixStream, error: String) -> Result<FdBrokerResponse, SandboxError> {
    let resp = FdBrokerResponse {
        ok: false,
        dev: None,
        ino: None,
        error: Some(error),
    };
    let payload = serde_json::to_vec(&resp).map_err(|e| {
        SandboxError::ScmRightsFailed(format!("failed to serialize denial response: {e}"))
    })?;
    stream.write_all(&payload)?;
    stream.flush()?;
    Ok(resp)
}

#[cfg(unix)]
fn read_line_bounded(stream: &mut UnixStream, max_bytes: usize) -> Result<Vec<u8>, SandboxError> {
    let mut out = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while out.len() < max_bytes {
        let n = stream.read(&mut byte)?;
        if n == 0 {
            break;
        }
        if byte[0] == b'\n' {
            return Ok(out);
        }
        out.push(byte[0]);
    }
    if out.len() >= max_bytes {
        return Err(SandboxError::ScmRightsFailed(format!(
            "broker request exceeded {max_bytes} bytes"
        )));
    }
    Ok(out)
}

#[cfg(target_os = "linux")]
mod linux_openat2 {
    use std::ffi::{CString, c_void};
    use std::mem::{size_of, zeroed};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use crate::broker::OpenedCapabilityFd;
    use crate::error::SandboxError;

    const SYS_OPENAT2: libc::c_long = 437;
    const RESOLVE_NO_XDEV: u64 = 0x01;
    const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;

    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }

    pub(super) fn open_beneath_root(
        root_dir: &Path,
        rel_path: &Path,
        write: bool,
    ) -> Result<OpenedCapabilityFd, SandboxError> {
        let c_root = CString::new(root_dir.as_os_str().as_bytes()).map_err(|_| {
            SandboxError::Openat2Rejected("root_dir contains interior NUL byte".to_string())
        })?;
        let c_rel = CString::new(rel_path.as_os_str().as_bytes()).map_err(|_| {
            SandboxError::Openat2Rejected("rel_path contains interior NUL byte".to_string())
        })?;

        // SAFETY: `c_root` is a valid NUL-terminated path; O_PATH | O_DIRECTORY | O_CLOEXEC opens a dir handle.
        let raw_root = unsafe {
            libc::open(
                c_root.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if raw_root < 0 {
            let err = std::io::Error::last_os_error();
            return Err(SandboxError::Openat2Rejected(format!(
                "failed to open root directory '{}': {err}",
                root_dir.display()
            )));
        }
        // SAFETY: `raw_root` is a valid, newly opened non-negative file descriptor.
        let root_fd = unsafe { OwnedFd::from_raw_fd(raw_root) };

        let how = if write {
            OpenHow {
                flags: (libc::O_RDWR | libc::O_CREAT | libc::O_CLOEXEC) as u64,
                mode: 0o600,
                resolve: RESOLVE_BENEATH
                    | RESOLVE_NO_SYMLINKS
                    | RESOLVE_NO_MAGICLINKS
                    | RESOLVE_NO_XDEV,
            }
        } else {
            OpenHow {
                flags: (libc::O_RDONLY | libc::O_CLOEXEC) as u64,
                mode: 0,
                resolve: RESOLVE_BENEATH
                    | RESOLVE_NO_SYMLINKS
                    | RESOLVE_NO_MAGICLINKS
                    | RESOLVE_NO_XDEV,
            }
        };

        // SAFETY: `root_fd` is a valid directory FD, `c_rel` is NUL-terminated, and `how` matches `struct open_how`.
        let raw_fd = unsafe {
            libc::syscall(
                SYS_OPENAT2,
                root_fd.as_raw_fd(),
                c_rel.as_ptr(),
                (&raw const how).cast::<c_void>(),
                size_of::<OpenHow>(),
            )
        };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            return Err(SandboxError::Openat2Rejected(format!(
                "openat2 rejected '{}' beneath '{}': {err}",
                rel_path.display(),
                root_dir.display()
            )));
        }
        // SAFETY: `raw_fd` is a newly opened non-negative file descriptor returned by `openat2`.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd as libc::c_int) };

        // SAFETY: `libc::stat` is a POD struct valid when zero-initialized.
        let mut st: libc::stat = unsafe { zeroed() };
        // SAFETY: `fd` is valid and `st` points to writable `struct stat`.
        if unsafe { libc::fstat(fd.as_raw_fd(), &raw mut st) } != 0 {
            let err = std::io::Error::last_os_error();
            return Err(SandboxError::Openat2Rejected(format!(
                "fstat failed on opened descriptor: {err}"
            )));
        }

        Ok(OpenedCapabilityFd {
            fd,
            dev: st.st_dev,
            ino: st.st_ino,
        })
    }
}

#[cfg(unix)]
mod unix_impl {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::net::UnixStream;
    use std::ptr;

    use crate::broker::PeerCredentials;
    use crate::error::SandboxError;

    #[repr(C)]
    struct AlignedCmsgBuf {
        _align: [libc::cmsghdr; 0],
        data: [u8; 64],
    }

    pub(super) fn get_peer_credentials(stream: &UnixStream) -> Result<PeerCredentials, SandboxError> {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `libc::ucred` is a POD struct valid when zero-initialized.
            let mut cred: libc::ucred = unsafe { zeroed() };
            let mut len = size_of::<libc::ucred>() as libc::socklen_t;
            // SAFETY: `stream` holds a valid AF_UNIX FD; `cred` and `len` match `SO_PEERCRED` ABI.
            let rc = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&raw mut cred).cast::<c_void>(),
                    &raw mut len,
                )
            };
            if rc != 0 || len != size_of::<libc::ucred>() as libc::socklen_t {
                let err = std::io::Error::last_os_error();
                return Err(SandboxError::PeerCredFailed(format!(
                    "SO_PEERCRED failed: {err}"
                )));
            }
            if cred.pid <= 0 {
                return Err(SandboxError::PeerCredFailed(format!(
                    "SO_PEERCRED returned non-positive pid {}",
                    cred.pid
                )));
            }
            Ok(PeerCredentials {
                pid: cred.pid,
                uid: cred.uid,
                gid: cred.gid,
            })
        }
        #[cfg(target_os = "macos")]
        {
            let mut uid: libc::uid_t = 0;
            let mut gid: libc::gid_t = 0;
            // SAFETY: `stream` holds a valid AF_UNIX FD and output pointers are valid.
            if unsafe { libc::getpeereid(stream.as_raw_fd(), &raw mut uid, &raw mut gid) } != 0 {
                let err = std::io::Error::last_os_error();
                return Err(SandboxError::PeerCredFailed(format!(
                    "getpeereid failed: {err}"
                )));
            }
            let mut pid: libc::pid_t = 0;
            let mut len = size_of::<libc::pid_t>() as libc::socklen_t;
            // SAFETY: `LOCAL_PEERPID` reads a `pid_t` from an AF_UNIX socket on macOS.
            let rc = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_LOCAL,
                    libc::LOCAL_PEERPID,
                    (&raw mut pid).cast::<c_void>(),
                    &raw mut len,
                )
            };
            if rc != 0 || pid <= 0 {
                return Err(SandboxError::PeerCredFailed(
                    "LOCAL_PEERPID failed on macOS".to_string(),
                ));
            }
            Ok(PeerCredentials { pid, uid, gid })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = stream;
            Err(SandboxError::UnsupportedPlatform(
                "peer credentials are only implemented on Linux and macOS".to_string(),
            ))
        }
    }

    pub(super) fn send_fd_with_payload(
        stream: &UnixStream,
        fd: BorrowedFd<'_>,
        payload: &[u8],
    ) -> Result<(), SandboxError> {
        if payload.is_empty() {
            return Err(SandboxError::ScmRightsFailed(
                "SCM_RIGHTS requires at least 1 byte of payload".to_string(),
            ));
        }

        // SAFETY: `CMSG_SPACE` is a pure size calculation for one `RawFd`.
        let cmsg_space = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as usize;
        let mut cmsg_buf = AlignedCmsgBuf {
            _align: [],
            data: [0u8; 64],
        };
        if cmsg_space > cmsg_buf.data.len() {
            return Err(SandboxError::ScmRightsFailed(
                "CMSG_SPACE exceeds aligned control buffer".to_string(),
            ));
        }

        let mut iov = libc::iovec {
            iov_base: payload.as_ptr().cast_mut().cast::<c_void>(),
            iov_len: payload.len(),
        };

        // SAFETY: `msghdr` is zero-initialized before setting all required fields.
        let mut msg: libc::msghdr = unsafe { zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.data.as_mut_ptr().cast::<c_void>();
        msg.msg_controllen = cmsg_space as _;

        // SAFETY: `msg` has an aligned, zeroed control buffer of `cmsg_space` bytes.
        let cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
        if cmsg.is_null() {
            return Err(SandboxError::ScmRightsFailed(
                "CMSG_FIRSTHDR returned null".to_string(),
            ));
        }

        let raw_fd = fd.as_raw_fd();
        // SAFETY: `cmsg` points within `cmsg_buf.data` and has space for `RawFd`.
        unsafe {
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32) as _;
            let data_ptr = libc::CMSG_DATA(cmsg);
            ptr::copy_nonoverlapping(
                (&raw const raw_fd).cast::<u8>(),
                data_ptr,
                size_of::<RawFd>(),
            );
        }

        #[cfg(target_os = "linux")]
        let flags = libc::MSG_NOSIGNAL;
        #[cfg(not(target_os = "linux"))]
        let flags = 0;

        // SAFETY: `stream` is valid and `msg` references live `iov` and `cmsg_buf`.
        let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &raw const msg, flags) };
        if sent < 0 {
            let err = std::io::Error::last_os_error();
            return Err(SandboxError::ScmRightsFailed(format!(
                "sendmsg(SCM_RIGHTS) failed: {err}"
            )));
        }
        if sent as usize != payload.len() {
            return Err(SandboxError::ScmRightsFailed(format!(
                "short sendmsg: sent {sent} of {} bytes",
                payload.len()
            )));
        }
        Ok(())
    }

    pub(super) fn recv_optional_fd_with_payload(
        stream: &UnixStream,
        max_payload: usize,
    ) -> Result<(Vec<u8>, Option<OwnedFd>), SandboxError> {
        if max_payload == 0 {
            return Err(SandboxError::ScmRightsFailed(
                "max_payload must be > 0".to_string(),
            ));
        }

        let mut payload = vec![0u8; max_payload];
        let mut cmsg_buf = AlignedCmsgBuf {
            _align: [],
            data: [0u8; 64],
        };
        let mut iov = libc::iovec {
            iov_base: payload.as_mut_ptr().cast::<c_void>(),
            iov_len: payload.len(),
        };

        // SAFETY: `msghdr` is zero-initialized before setting all required pointers and lengths.
        let mut msg: libc::msghdr = unsafe { zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.data.as_mut_ptr().cast::<c_void>();
        msg.msg_controllen = cmsg_buf.data.len() as _;

        #[cfg(target_os = "linux")]
        let flags = libc::MSG_CMSG_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let flags = 0;

        // SAFETY: `stream` is valid and `msg` points to live writable `payload` and `cmsg_buf`.
        let received = unsafe { libc::recvmsg(stream.as_raw_fd(), &raw mut msg, flags) };
        if received < 0 {
            let err = std::io::Error::last_os_error();
            return Err(SandboxError::ScmRightsFailed(format!(
                "recvmsg failed: {err}"
            )));
        }
        if received == 0 {
            return Err(SandboxError::ScmRightsFailed(
                "peer closed socket before sending response".to_string(),
            ));
        }

        let extracted = extract_scm_rights_fd(&msg)?;
        if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
            return Err(SandboxError::ScmRightsFailed(
                "ancillary control data truncated (MSG_CTRUNC)".to_string(),
            ));
        }

        payload.truncate(received as usize);
        Ok((payload, extracted))
    }

    fn extract_scm_rights_fd(msg: &libc::msghdr) -> Result<Option<OwnedFd>, SandboxError> {
        let mut found: Option<OwnedFd> = None;
        // SAFETY: `CMSG_LEN` is a pure ABI length computation.
        let min_len = unsafe { libc::CMSG_LEN(size_of::<RawFd>() as u32) } as usize;

        // SAFETY: `msg` was populated by a successful `recvmsg` call.
        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(msg) };
        while !cmsg.is_null() {
            // SAFETY: `cmsg` is a valid aligned header inside `msg.msg_control`.
            let (level, ty, len) = unsafe {
                (
                    (*cmsg).cmsg_level,
                    (*cmsg).cmsg_type,
                    (*cmsg).cmsg_len as usize,
                )
            };
            if level == libc::SOL_SOCKET && ty == libc::SCM_RIGHTS && len >= min_len {
                let data_bytes = len - (min_len - size_of::<RawFd>());
                let fd_count = data_bytes / size_of::<RawFd>();
                // SAFETY: `CMSG_DATA(cmsg)` points to `fd_count` packed `RawFd` values.
                let data_ptr = unsafe { libc::CMSG_DATA(cmsg) };
                for idx in 0..fd_count {
                    // SAFETY: Offset `idx * size_of::<RawFd>()` stays within `cmsg_len`.
                    let raw_fd = unsafe {
                        ptr::read_unaligned(
                            data_ptr.add(idx * size_of::<RawFd>()).cast::<RawFd>(),
                        )
                    };
                    if raw_fd >= 0 {
                        #[cfg(not(target_os = "linux"))]
                        // SAFETY: Setting FD_CLOEXEC on newly received descriptor on non-Linux Unix.
                        unsafe {
                            libc::fcntl(raw_fd, libc::F_SETFD, libc::FD_CLOEXEC);
                        }
                        // SAFETY: Each descriptor received via SCM_RIGHTS is newly owned by this process.
                        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
                        if found.is_none() {
                            found = Some(owned);
                        }
                        // Any extra descriptors are dropped immediately here, preventing leaks.
                    }
                }
            }
            // SAFETY: Advancing to the next control header within `msg`.
            cmsg = unsafe { libc::CMSG_NXTHDR(msg, cmsg) };
        }
        Ok(found)
    }
}
