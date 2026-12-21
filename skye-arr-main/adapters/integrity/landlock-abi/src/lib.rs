//! Landlock ABI probe, descriptor closing, and the forked `execveat` probe.
//!
//! `adapter-integrity` forbids `unsafe`. The version probe is one `syscall`
//! with a null attribute pointer, which this crate isolates. `sandbox-exec`
//! also forbids `unsafe`, so the `execveat` self-test forks here.
//!
//! Posture: A probe is not confinement and not a send.

// Unit tests unwrap on purpose. Without cfg(test) the library target still denies unwrap, expect, and panic.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::ffi::CString;
use std::path::Path;
use std::time::{Duration, Instant};

/// Why [`probe`] could not read a Landlock ABI version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeError {
    /// `landlock_create_ruleset` returned `ENOSYS`. The kernel was built
    /// without `CONFIG_SECURITY_LANDLOCK`.
    NotBuilt,
    /// `EOPNOTSUPP`. Landlock is compiled in and disabled.
    NotEnabled,
    /// Any other errno. Callers must fail closed.
    Other(i32),
}

/// What the forked `execveat` probe observed.
///
/// Exit 11 is seccomp `EPERM`. Exit 10 is `EACCES`. Exit 0, a signal, or a
/// timeout means the call was not denied by seccomp: the child ran the target
/// or never reported an errno. Those are failures for `--prove`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecveatProbe {
    /// Child exited 11. Seccomp returned `EPERM`.
    SeccompDenied,
    /// Child exited 10. Unix permissions or Landlock returned `EACCES`.
    AccessDenied,
    /// Child exited with some other code.
    Other(i32),
    /// Child ran the target (exit 0), was signaled, or did not exit in time.
    NotDenied,
}

/// Returns the kernel's Landlock ABI version, or why the probe failed.
///
/// A successful return is at least 1. This does not restrict the process.
#[allow(unsafe_code)]
pub fn probe() -> Result<u32, ProbeError> {
    #[cfg(not(target_os = "linux"))]
    {
        return Err(ProbeError::NotBuilt);
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: LANDLOCK_CREATE_RULESET_VERSION (flags = 1) does not read
        // the attribute pointer. Size 0 and a null pointer are the documented
        // probe. The return value is an ABI integer or -1 with errno set.
        let rc = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, 0, 0, 1) };
        if rc > 0 {
            return Ok(rc as u32);
        }
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        Err(match err {
            e if e == libc::ENOSYS => ProbeError::NotBuilt,
            e if e == libc::EOPNOTSUPP => ProbeError::NotEnabled,
            other => ProbeError::Other(other),
        })
    }
}

/// Set `FD_CLOEXEC` and close every descriptor numbered `start` or higher.
///
/// `sandbox-exec` calls this with `3` after Landlock is installed and before
/// `exec`, so the runner inherits stdin, stdout, and stderr only. Descriptors
/// this process opened for rules are already `O_CLOEXEC`; this closes anything
/// inherited as well.
///
/// The fd-number reuse TOCTOU window (a number closed and reassigned between
/// the `/proc/self/fd` read and `close`) is acceptable only because this runs
/// before `exec` in a single-threaded process. No other thread can open a
/// descriptor in that window.
#[allow(unsafe_code)]
pub fn close_fds_from(start: i32) {
    let mut fds = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/proc/self/fd") {
        for entry in entries.flatten() {
            if let Ok(number) = entry.file_name().to_string_lossy().parse::<i32>()
                && number >= start
            {
                fds.push(number);
            }
        }
    }
    for fd in fds {
        // SAFETY: `fd` was listed in this process's `/proc/self/fd`. `fcntl`
        // and `close` on a number that disappeared return `EBADF` and do not
        // close a different descriptor. No pointer is dereferenced. See the
        // TOCTOU note on this function.
        unsafe {
            let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            let _ = libc::close(fd);
        }
    }
}

/// Errno from `clone3` with a null argument pointer.
///
/// A seccomp filter that returns `ENOSYS` makes this `ENOSYS`. An unfiltered
/// kernel returns `EFAULT` for the null pointer. The prove floor accepts only
/// `ENOSYS`.
#[allow(unsafe_code)]
pub fn clone3_errno() -> i32 {
    #[cfg(not(target_os = "linux"))]
    {
        return libc::ENOSYS;
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: a null `clone_args` pointer is rejected by the kernel with
        // `EFAULT` when `clone3` is implemented. No memory is read when the
        // seccomp filter returns `ENOSYS` before the kernel copies the struct.
        let rc = unsafe { libc::syscall(libc::SYS_clone3, std::ptr::null::<u8>(), 0usize) };
        if rc == 0 {
            // A successful clone3 in the child would be a sandbox escape of this probe.
            unsafe { libc::_exit(127) };
        }
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }
}

/// True when the kernel reports `no_new_privs`.
///
/// The sandbox `prctl` filter allows only `PR_SET_NO_NEW_PRIVS`, so this reads
/// `/proc/self/status` instead of `PR_GET_NO_NEW_PRIVS`.
pub fn no_new_privs_set() -> bool {
    let Ok(text) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    text.lines()
        .find(|line| line.starts_with("NoNewPrivs:"))
        .and_then(|line| line.split_whitespace().nth(1))
        == Some("1")
}

/// True when `fd` is not an open descriptor.
#[allow(unsafe_code)]
pub fn fd_is_closed(fd: i32) -> bool {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = fd;
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `F_GETFD` on a closed descriptor returns `EBADF` and does not
        // open or close anything.
        let rc = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EBADF)
    }
}

/// True when every thread in this process reports seccomp filter mode.
///
/// Mode 2 is `SECCOMP_MODE_FILTER`. A thread still in mode 0 means TSYNC did
/// not cover the process.
pub fn every_thread_is_seccomp_filtered() -> bool {
    let Ok(entries) = std::fs::read_dir("/proc/self/task") else {
        return false;
    };
    let mut seen = 0usize;
    for entry in entries.flatten() {
        let status = entry.path().join("status");
        let Ok(text) = std::fs::read_to_string(status) else {
            return false;
        };
        let Some(line) = text.lines().find(|line| line.starts_with("Seccomp:")) else {
            return false;
        };
        if line.split_whitespace().nth(1) != Some("2") {
            return false;
        }
        seen += 1;
    }
    seen > 0
}

/// Map a child exit code onto the probe result. `None` is a timeout or signal.
pub fn classify_execveat_exit(code: Option<i32>) -> ExecveatProbe {
    match code {
        Some(11) => ExecveatProbe::SeccompDenied,
        Some(10) => ExecveatProbe::AccessDenied,
        Some(0) => ExecveatProbe::NotDenied,
        Some(other) => ExecveatProbe::Other(other),
        None => ExecveatProbe::NotDenied,
    }
}

/// Fork, `execveat` `binary` in the child, and return without replacing the caller.
///
/// The child encodes errno in its exit code (`EPERM` → 11, `EACCES` → 10,
/// other → 13). A child that becomes `binary` exits 0 or is killed when the
/// wait times out; both are [`ExecveatProbe::NotDenied`]. The caller must
/// already have installed Landlock and seccomp when this is the `--prove` probe:
/// the child inherits both.
#[allow(unsafe_code)]
pub fn fork_execveat_probe(binary: &Path) -> Result<ExecveatProbe, String> {
    let path = binary
        .to_str()
        .ok_or("execveat target is not utf-8")?
        .to_owned();
    let c_path = CString::new(path).map_err(|_| "execveat target contains a nul".to_owned())?;
    // SAFETY: `fork` is process-global. The child only opens the target,
    // calls `execveat`, or `_exit`s. The parent only `waitpid`s and, on
    // timeout, `kill`s that pid. Callers of the prove path are single-threaded
    // after confinement.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err("execveat probe fork failed".into());
    }
    if pid == 0 {
        child_execveat(&c_path);
    }
    Ok(classify_execveat_exit(wait_child(pid)))
}

#[allow(unsafe_code)]
fn child_execveat(path: &CString) -> ! {
    // SAFETY: `path` is a nul-terminated C string. On failure the child
    // terminates with `_exit` and does not run parent destructors.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        exit_errno();
    }
    let argv = [path.as_ptr() as *mut libc::c_char, std::ptr::null_mut()];
    let envp = [std::ptr::null_mut::<libc::c_char>()];
    let _rc = unsafe { libc::execveat(fd, path.as_ptr(), argv.as_ptr(), envp.as_ptr(), 0) };
    exit_errno();
}

#[allow(unsafe_code)]
fn exit_errno() -> ! {
    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    let code = if err == libc::EPERM {
        11
    } else if err == libc::EACCES {
        10
    } else {
        13
    };
    unsafe { libc::_exit(code) }
}

#[allow(unsafe_code)]
fn wait_child(pid: i32) -> Option<i32> {
    let deadline = Instant::now() + Duration::from_millis(1500);
    loop {
        let mut status = 0;
        let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if rc == pid {
            if libc::WIFEXITED(status) {
                return Some(libc::WEXITSTATUS(status));
            }
            return None;
        }
        if rc < 0 {
            return None;
        }
        if Instant::now() >= deadline {
            unsafe { libc::kill(pid, libc::SIGKILL) };
            let _ = unsafe { libc::waitpid(pid, &mut status, 0) };
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execveat_exit_11_is_seccomp_and_10_is_not() {
        assert_eq!(classify_execveat_exit(Some(11)), ExecveatProbe::SeccompDenied);
        assert_eq!(classify_execveat_exit(Some(10)), ExecveatProbe::AccessDenied);
        assert_eq!(classify_execveat_exit(Some(0)), ExecveatProbe::NotDenied);
        assert_eq!(classify_execveat_exit(None), ExecveatProbe::NotDenied);
        assert_eq!(classify_execveat_exit(Some(13)), ExecveatProbe::Other(13));
    }

    #[test]
    fn execveat_probe_forks_so_a_permitted_target_does_not_replace_the_caller() {
        let before = std::process::id();
        let probe = fork_execveat_probe(Path::new("/bin/true")).expect("fork");
        assert_eq!(std::process::id(), before);
        assert_eq!(probe, ExecveatProbe::NotDenied);
    }
}
