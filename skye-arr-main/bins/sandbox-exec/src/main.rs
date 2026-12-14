//! Apply resource limits and a seccomp allowlist, then `exec` a local runner.
//!
//! Landlock is a filesystem policy. This program is the syscall and resource
//! policy for a verified local model runner. It does not download anything
//! and it does not invoke a shell.
//!
//! Allowed syscalls (x86_64 names): `read`, `write`, `close`, `fstat`,
//! `lseek`, `mmap`, `mprotect`, `munmap`, `brk`, `rt_sigaction`,
//! `rt_sigprocmask`, `rt_sigreturn`, `ioctl`, `pread64`, `pwrite64`,
//! `readv`, `writev`, `access`, `pipe`, `dup`, `dup2`, `nanosleep`,
//! `getpid`, `exit`, `fcntl`, `getcwd`, `readlink`, `execve`, `arch_prctl`,
//! `gettid`, `futex`, `set_tid_address`, `clock_gettime`, `exit_group`,
//! `openat`, `newfstatat`, `set_robust_list`, `getrandom`, `rseq`,
//! `prlimit64`, `statx`, `clone`, `clone3`, `madvise`, `mremap`, `getuid`,
//! `geteuid`, `getgid`, `getegid`, `readlinkat`, `faccessat`, `faccessat2`,
//! `ppoll`, `pselect6`, `prctl`, `sigaltstack`, `sched_getaffinity`,
//! `sched_yield`, `uname`, `sysinfo`, `getdents64`, `dup3`, `pipe2`,
//! `clock_nanosleep`, `close_range`.
//!
//! Not allowed: `socket`, `connect`, `bind`, `accept`, `kill`, `ptrace`,
//! `bpf`, `mount`, `io_uring_*`. `execve` stays allowed because the filter
//! is installed in this process and must survive the transition into the
//! runner.
//!
//! Resource bounds this binary will install, and the caps it refuses to exceed:
//! - address space (`RLIMIT_AS`): 8 MiB through 2 GiB. Overshoot is `SIGKILL` or `ENOMEM`.
//! - CPU (`RLIMIT_CPU`): 1 through 60 seconds. Overshoot is `SIGXCPU`.
//! - processes (`RLIMIT_NPROC`): 1 through 1024. Overshoot is `EAGAIN` on `clone`.
//! - open files (`RLIMIT_NOFILE`): 8 through 64.
//!
//! `--prove` installs the filter and exits 0 only if `socket` returns an error.

#![forbid(unsafe_code)]
// Unit tests unwrap on purpose. Without cfg(test) the library target still denies unwrap, expect, and panic.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::collections::BTreeMap;
use std::env;
use std::ffi::CString;
use std::path::Path;
use std::process::ExitCode;

use nix::sys::resource::{Resource, setrlimit};
use nix::sys::socket::{AddressFamily, SockFlag, SockType, socket};
use seccompiler::{SeccompAction, SeccompFilter, apply_filter};

const AS_MIN: u64 = 8 * 1024 * 1024;
const AS_MAX: u64 = 2 * 1024 * 1024 * 1024;
const CPU_MAX: u64 = 60;
const NPROC_MAX: u64 = 1024;
const NOFILE_MIN: u64 = 8;
const NOFILE_MAX: u64 = 64;

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(message) => {
            eprintln!("sandbox-exec: {message}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode, String> {
    let mut as_limit = 512 * 1024 * 1024;
    let mut cpu = 20u64;
    let mut nproc = 256u64;
    let mut nofile = 32u64;
    let mut prove = false;
    let mut program: Vec<String> = Vec::new();
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--prove" => prove = true,
            "--as" => as_limit = number(&mut args, "--as")?,
            "--cpu" => cpu = number(&mut args, "--cpu")?,
            "--nproc" => nproc = number(&mut args, "--nproc")?,
            "--nofile" => nofile = number(&mut args, "--nofile")?,
            "--" => {
                program.extend(args);
                break;
            }
            _ => return Err("unknown argument".into()),
        }
    }
    if !(AS_MIN..=AS_MAX).contains(&as_limit) {
        return Err("address-space limit is outside 8MiB..=2GiB".into());
    }
    if !(1..=CPU_MAX).contains(&cpu) {
        return Err("cpu limit is outside 1..=60 seconds".into());
    }
    if !(1..=NPROC_MAX).contains(&nproc) {
        return Err("process limit is outside 1..=1024".into());
    }
    if !(NOFILE_MIN..=NOFILE_MAX).contains(&nofile) {
        return Err("nofile limit is outside 8..=64".into());
    }
    if !prove && program.is_empty() {
        return Err("missing program after --".into());
    }
    if !prove {
        let path = &program[0];
        if !path.starts_with('/') || path.contains("://") || is_shell(path) {
            return Err("runner must be an absolute local binary, not a shell or a URL".into());
        }
    }
    apply_limits(as_limit, cpu, nproc, nofile)?;
    install_allowlist()?;
    if prove {
        match socket(AddressFamily::Inet, SockType::Stream, SockFlag::empty(), None) {
            Ok(_) => return Err("socket was allowed".into()),
            Err(_) => {
                println!("seccomp-ok");
                return Ok(ExitCode::SUCCESS);
            }
        }
    }
    exec_program(&program)
}

fn number(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<u64, String> {
    let text = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
    text.parse::<u64>()
        .map_err(|_| format!("{flag} is not a number"))
}

fn is_shell(path: &str) -> bool {
    matches!(
        Path::new(path).file_name().and_then(|name| name.to_str()),
        Some("sh" | "bash" | "dash" | "zsh" | "ksh" | "csh")
    )
}

fn apply_limits(as_limit: u64, cpu: u64, nproc: u64, nofile: u64) -> Result<(), String> {
    setrlimit(Resource::RLIMIT_AS, as_limit, as_limit).map_err(|_| "RLIMIT_AS failed")?;
    setrlimit(Resource::RLIMIT_CPU, cpu, cpu).map_err(|_| "RLIMIT_CPU failed")?;
    setrlimit(Resource::RLIMIT_NPROC, nproc, nproc).map_err(|_| "RLIMIT_NPROC failed")?;
    setrlimit(Resource::RLIMIT_NOFILE, nofile, nofile).map_err(|_| "RLIMIT_NOFILE failed")?;
    Ok(())
}

fn install_allowlist() -> Result<(), String> {
    let arch = std::env::consts::ARCH
        .try_into()
        .map_err(|_| "this architecture has no seccomp filter")?;
    let mut rules: BTreeMap<i64, Vec<seccompiler::SeccompRule>> = BTreeMap::new();
    for number in allow_numbers() {
        rules.insert(number, Vec::new());
    }
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Errno(libc::EPERM as u32),
        SeccompAction::Allow,
        arch,
    )
    .map_err(|_| "seccomp filter was rejected")?;
    let program: seccompiler::BpfProgram = filter
        .try_into()
        .map_err(|_| "seccomp program was not compiled")?;
    apply_filter(&program).map_err(|_| "seccomp filter was not installed")?;
    Ok(())
}

fn allow_numbers() -> Vec<i64> {
    vec![
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_close,
        libc::SYS_fstat,
        libc::SYS_lseek,
        libc::SYS_mmap,
        libc::SYS_mprotect,
        libc::SYS_munmap,
        libc::SYS_brk,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_ioctl,
        libc::SYS_pread64,
        libc::SYS_pwrite64,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_access,
        libc::SYS_pipe,
        libc::SYS_dup,
        libc::SYS_dup2,
        libc::SYS_nanosleep,
        libc::SYS_getpid,
        libc::SYS_exit,
        libc::SYS_fcntl,
        libc::SYS_getcwd,
        libc::SYS_readlink,
        libc::SYS_execve,
        libc::SYS_arch_prctl,
        libc::SYS_gettid,
        libc::SYS_futex,
        libc::SYS_set_tid_address,
        libc::SYS_clock_gettime,
        libc::SYS_exit_group,
        libc::SYS_openat,
        libc::SYS_newfstatat,
        libc::SYS_set_robust_list,
        libc::SYS_getrandom,
        libc::SYS_rseq,
        libc::SYS_prlimit64,
        libc::SYS_statx,
        libc::SYS_clone,
        libc::SYS_clone3,
        libc::SYS_madvise,
        libc::SYS_mremap,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_readlinkat,
        libc::SYS_faccessat,
        libc::SYS_faccessat2,
        libc::SYS_ppoll,
        libc::SYS_pselect6,
        libc::SYS_prctl,
        libc::SYS_sigaltstack,
        libc::SYS_sched_getaffinity,
        libc::SYS_sched_yield,
        libc::SYS_uname,
        libc::SYS_sysinfo,
        libc::SYS_getdents64,
        libc::SYS_dup3,
        libc::SYS_pipe2,
        libc::SYS_clock_nanosleep,
        libc::SYS_close_range,
    ]
}

fn exec_program(program: &[String]) -> Result<ExitCode, String> {
    let mut c_args = Vec::with_capacity(program.len());
    for arg in program {
        c_args.push(CString::new(arg.as_str()).map_err(|_| "argument contains a nul")?);
    }
    if nix::unistd::execv(&c_args[0], &c_args).is_err() {
        return Err("exec failed".into());
    }
    Ok(ExitCode::SUCCESS)
}
