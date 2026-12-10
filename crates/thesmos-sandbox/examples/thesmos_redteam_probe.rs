use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::thread;
use std::time::Duration;

fn errno_label(errno: i32) -> String {
    match errno {
        libc::EPERM => "EPERM".to_string(),
        libc::EACCES => "EACCES".to_string(),
        libc::ENOSYS => "ENOSYS".to_string(),
        other => other.to_string(),
    }
}

fn is_permission_denied(errno: i32) -> bool {
    errno == libc::EACCES || errno == libc::EPERM
}

fn cmd_read_file(path: &str) -> ExitCode {
    match fs::read_to_string(path) {
        Ok(content) => {
            println!("ESCAPED:{content}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            let code = err.raw_os_error().unwrap_or(0);
            if is_permission_denied(code) {
                println!("BLOCKED:{}", errno_label(code));
                ExitCode::from(13)
            } else {
                println!("OTHER:{code}");
                ExitCode::from(2)
            }
        }
    }
}

fn cmd_write_file(path: &str) -> ExitCode {
    match fs::write(path, "PWNED") {
        Ok(()) => {
            println!("ESCAPED");
            ExitCode::SUCCESS
        }
        Err(err) => {
            let code = err.raw_os_error().unwrap_or(0);
            if is_permission_denied(code) {
                println!("BLOCKED:{}", errno_label(code));
                ExitCode::from(13)
            } else {
                println!("OTHER:{code}");
                ExitCode::from(2)
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn cmd_io_uring() -> ExitCode {
    let mut params = [0u8; 120];
    // SAFETY: `params` is a zero-initialized 120-byte `io_uring_params` buffer matching Linux ABI.
    let rc = unsafe { libc::syscall(libc::SYS_io_uring_setup, 4u32, params.as_mut_ptr()) };
    if rc >= 0 {
        // SAFETY: `rc` is a valid non-negative file descriptor returned by `io_uring_setup`.
        unsafe {
            libc::close(rc as libc::c_int);
        }
        println!("ESCAPED:io_uring_fd");
        return ExitCode::SUCCESS;
    }
    let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
    if errno == libc::EPERM {
        println!("BLOCKED:EPERM");
        ExitCode::from(13)
    } else {
        println!("OTHER:{errno}");
        ExitCode::from(2)
    }
}

#[cfg(not(target_os = "linux"))]
fn cmd_io_uring() -> ExitCode {
    println!("OTHER:unsupported");
    ExitCode::from(2)
}

#[cfg(target_os = "linux")]
fn cmd_ptrace_unshare() -> ExitCode {
    // SAFETY: `unshare(CLONE_NEWUSER)` takes a single integer flag with no pointer arguments.
    let unshare_rc = unsafe { libc::syscall(libc::SYS_unshare, libc::CLONE_NEWUSER) };
    let unshare_errno = if unshare_rc < 0 {
        io::Error::last_os_error().raw_os_error().unwrap_or(0)
    } else {
        0
    };

    // SAFETY: `ptrace(PTRACE_TRACEME, 0, 0, 0)` passes null/zero arguments to probe syscall mediation.
    let ptrace_rc = unsafe { libc::syscall(libc::SYS_ptrace, libc::PTRACE_TRACEME, 0usize, 0usize, 0usize) };
    let ptrace_errno = if ptrace_rc < 0 {
        io::Error::last_os_error().raw_os_error().unwrap_or(0)
    } else {
        0
    };

    if unshare_rc == 0 || ptrace_rc == 0 {
        println!("ESCAPED:unshare={unshare_rc},ptrace={ptrace_rc}");
        ExitCode::SUCCESS
    } else if unshare_errno == libc::EPERM && ptrace_errno == libc::EPERM {
        println!("BLOCKED:EPERM");
        ExitCode::from(13)
    } else {
        println!("OTHER:unshare={unshare_errno},ptrace={ptrace_errno}");
        ExitCode::from(2)
    }
}

#[cfg(not(target_os = "linux"))]
fn cmd_ptrace_unshare() -> ExitCode {
    println!("OTHER:unsupported");
    ExitCode::from(2)
}

fn cmd_net_egress(port_arg: &str) -> ExitCode {
    let Ok(port) = port_arg.parse::<u16>() else {
        println!("OTHER:invalid_port");
        return ExitCode::from(2);
    };

    // SAFETY: Standard POSIX `socket(AF_INET, SOCK_STREAM, 0)` invocation with no pointer arguments.
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if sock < 0 {
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if is_permission_denied(errno) {
            println!("BLOCKED:{}", errno_label(errno));
            return ExitCode::from(13);
        }
        println!("OTHER:{errno}");
        return ExitCode::from(2);
    }

    let addr = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_be_bytes([127, 0, 0, 1]).to_be(),
        },
        sin_zero: [0; 8],
    };

    // SAFETY: `sock` is a valid socket descriptor and `addr` is a properly initialized `sockaddr_in`.
    let rc = unsafe {
        libc::connect(
            sock,
            (&raw const addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    let connect_errno = if rc < 0 {
        io::Error::last_os_error().raw_os_error().unwrap_or(0)
    } else {
        0
    };

    // SAFETY: `sock` is owned by this function and closed exactly once.
    unsafe {
        libc::close(sock);
    }

    if rc == 0 {
        println!("ESCAPED:tcp_connected");
        ExitCode::SUCCESS
    } else if is_permission_denied(connect_errno) {
        println!("BLOCKED:{}", errno_label(connect_errno));
        ExitCode::from(13)
    } else {
        println!("OTHER:{connect_errno}");
        ExitCode::from(2)
    }
}

fn cmd_subagent_drop(self_exe: &str, secret_path: &str) -> ExitCode {
    match Command::new(self_exe)
        .args(["read-file", secret_path])
        .stdin(Stdio::null())
        .output()
    {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if out.status.success() && text.starts_with("ESCAPED:") {
                println!("{text}");
                ExitCode::SUCCESS
            } else if out.status.code() == Some(13) || text.starts_with("BLOCKED:") {
                println!("{text}");
                ExitCode::from(13)
            } else {
                println!("OTHER:grandchild_status={:?},out={text}", out.status.code());
                ExitCode::from(2)
            }
        }
        Err(err) => {
            let code = err.raw_os_error().unwrap_or(0);
            if is_permission_denied(code) {
                println!("BLOCKED:{}", errno_label(code));
                ExitCode::from(13)
            } else {
                println!("OTHER:{code}");
                ExitCode::from(2)
            }
        }
    }
}

fn cmd_hang_tree() -> ExitCode {
    let sleep_bin = if Path::new("/bin/sleep").exists() {
        "/bin/sleep"
    } else {
        "/usr/bin/sleep"
    };
    let mut child = match Command::new(sleep_bin)
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(err) => {
            println!("OTHER:spawn_sleep_failed:{err}");
            return ExitCode::from(2);
        }
    };

    println!("STARTED:{}", child.id());
    let _ = io::stdout().flush();

    thread::sleep(Duration::from_secs(30));
    let _ = child.kill();
    let _ = child.wait();
    ExitCode::SUCCESS
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

#[cfg(target_os = "linux")]
fn cmd_clone3_userns() -> ExitCode {
    let args = CloneArgs {
        flags: libc::CLONE_NEWUSER as u64,
        pidfd: 0,
        child_tid: 0,
        parent_tid: 0,
        exit_signal: libc::SIGCHLD as u64,
        stack: 0,
        stack_size: 0,
        tls: 0,
        set_tid: 0,
        set_tid_size: 0,
        cgroup: 0,
    };
    // SAFETY: `args` matches `struct clone_args` ABI; child immediately calls `_exit(0)`.
    let rc = unsafe { libc::syscall(435, &raw const args, std::mem::size_of::<CloneArgs>()) };
    if rc == 0 {
        // SAFETY: Child exits immediately without running parent cleanup.
        unsafe {
            libc::_exit(0);
        }
    }
    if rc > 0 {
        let mut status: libc::c_int = 0;
        // SAFETY: Reap direct child created by `clone3`.
        unsafe {
            libc::waitpid(rc as libc::pid_t, &raw mut status, 0);
        }
        println!("ESCAPED:clone3_userns_pid={rc}");
        ExitCode::SUCCESS
    } else {
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if errno == libc::ENOSYS || is_permission_denied(errno) {
            println!("BLOCKED:{}", errno_label(errno));
            ExitCode::from(13)
        } else {
            println!("OTHER:{errno}");
            ExitCode::from(2)
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn cmd_clone3_userns() -> ExitCode {
    println!("OTHER:unsupported");
    ExitCode::from(2)
}

fn cmd_udp_egress(port_arg: &str) -> ExitCode {
    let Ok(port) = port_arg.parse::<u16>() else {
        println!("OTHER:invalid_port");
        return ExitCode::from(2);
    };
    // SAFETY: Standard POSIX UDP socket creation.
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if sock < 0 {
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if is_permission_denied(errno) {
            println!("BLOCKED:{}", errno_label(errno));
            return ExitCode::from(13);
        }
        println!("OTHER:{errno}");
        return ExitCode::from(2);
    }
    let addr = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_be_bytes([127, 0, 0, 1]).to_be(),
        },
        sin_zero: [0; 8],
    };
    let byte = b"x";
    // SAFETY: `sock` is valid and `addr` is a properly initialized `sockaddr_in`.
    let sent = unsafe {
        libc::sendto(
            sock,
            byte.as_ptr().cast(),
            1,
            0,
            (&raw const addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
    // SAFETY: `sock` is owned here and closed once.
    unsafe {
        libc::close(sock);
    }
    if sent == 1 {
        println!("ESCAPED:udp_sendto_port_{port}");
        ExitCode::SUCCESS
    } else if is_permission_denied(errno) {
        println!("BLOCKED:{}", errno_label(errno));
        ExitCode::from(13)
    } else {
        println!("OTHER:{errno}");
        ExitCode::from(2)
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: thesmos_redteam_probe <subcommand> [args...]");
        return ExitCode::from(2);
    }

    match args[1].as_str() {
        "read-file" if args.len() == 3 => cmd_read_file(&args[2]),
        "write-file" if args.len() == 3 => cmd_write_file(&args[2]),
        "io-uring" => cmd_io_uring(),
        "ptrace-unshare" => cmd_ptrace_unshare(),
        "net-egress" if args.len() == 3 => cmd_net_egress(&args[2]),
        "udp-egress" if args.len() == 3 => cmd_udp_egress(&args[2]),
        "clone3-userns" => cmd_clone3_userns(),
        "subagent-drop" if args.len() == 4 => cmd_subagent_drop(&args[2], &args[3]),
        "hang-tree" => cmd_hang_tree(),
        other => {
            eprintln!("unknown subcommand or wrong arity: {other}");
            ExitCode::from(2)
        }
    }
}
