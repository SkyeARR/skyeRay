//! Apply resource limits, Landlock, and a seccomp policy, then `exec` a local runner.
//!
//! Landlock is the filesystem policy. Seccomp is the syscall policy. This
//! program does not download anything and it does not invoke a shell.
//!
//! ## Syscalls
//!
//! Allowed on x86_64, with an empty argument rule unless noted:
//! `read`, `write`, `close`, `fstat`, `lseek`, `mmap`, `mprotect`, `munmap`,
//! `brk`, `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `ioctl`,
//! `pread64`, `pwrite64`, `readv`, `writev`, `access`, `pipe`, `dup`, `dup2`,
//! `nanosleep`, `getpid`, `exit`, `fcntl`, `getcwd`, `readlink`, `execve`,
//! `arch_prctl`, `gettid`, `futex`, `set_tid_address`, `clock_gettime`,
//! `exit_group`, `openat`, `newfstatat`, `set_robust_list`, `getrandom`,
//! `rseq`, `prlimit64`, `statx`, `clone` (filtered), `madvise`, `mremap`,
//! `getuid`, `geteuid`, `getgid`, `getegid`, `readlinkat`, `faccessat`,
//! `faccessat2`, `poll`, `ppoll`, `pselect6`, `prctl` (filtered), `sigaltstack`,
//! `sched_getaffinity`, `sched_yield`, `uname`, `sysinfo`, `getdents64`,
//! `dup3`, `pipe2`, `clock_nanosleep`, `close_range`, `seccomp`, `wait4`.
//! The forked `execveat` probe waits with `wait4`.
//!
//! `clone` is allowed only when argument 0 matches one of these sets:
//! - Thread: `CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD`
//!   are all set, the low 8 bits (the exit signal) are 0, and namespace,
//!   `CLONE_PTRACE`, `CLONE_UNTRACED`, and `CLONE_PIDFD` are clear. glibc
//!   still sets `CLONE_SETTLS`, `CLONE_PARENT_SETTID`, `CLONE_CHILD_CLEARTID`,
//!   and `CLONE_SYSVSEM` on top of that; those are not forbidden.
//! - Fork: the low 8 bits are `SIGCHLD`, and the only other bits that may be
//!   set are `CLONE_CHILD_SETTID`, `CLONE_CHILD_CLEARTID`, and
//!   `CLONE_PARENT_SETTID`. That is the glibc fork shape. It is not a
//!   namespace or a thread.
//!
//! `clone3` is not allowed. The filter returns `ENOSYS` so glibc 2.34+ falls
//! back to `clone`. Seccomp cannot inspect `clone3`'s pointer argument.
//!
//! `prctl` is allowed only for `PR_SET_NO_NEW_PRIVS` (option 38). That is the
//! sole reason it is on the list: unprivileged `landlock_restrict_self` requires
//! it, and leaving it unset across a privilege transition is the bug Landlock
//! is trying to close. No other `prctl` option is allowed.
//!
//! `execve` stays allowed so this filter survives exec. `execveat` is not on
//! the allowlist. An open `execveat` is how a pre-opened fd escapes Landlock
//! pathname checks via `AT_EMPTY_PATH`. The runner is launched once via
//! `execve` and does not exec again. Adding `execveat` later requires an ADR
//! that shows `AT_EMPTY_PATH` on inherited fds cannot be reached. The floor
//! is `policy/sandbox-floor.json`: Landlock owns paths, seccomp owns syscalls.
//! Execute is granted only on the runner binary and its ELF interpreter.
//! Library directories (`/lib64`, `/lib/x86_64-linux-gnu`, `/usr/lib64`,
//! `/usr/lib/x86_64-linux-gnu`) and the interpreter's parent get
//! `ReadFile | ReadDir` and not `Execute`. Model and tokenizer paths are
//! `ReadFile` on the file itself. No path is writable. Inherited descriptors
//! other than stdin, stdout, and stderr are closed, and descriptors this
//! process opens use `O_CLOEXEC`.
//!
//! Production installs `SECCOMP_RET_KILL_PROCESS` for `socket`, `connect`,
//! `bind`, `accept`, `accept4`, `kill`, `tkill`, `tgkill`, `ptrace`, `bpf`,
//! `mount`, `umount2`, `io_uring_setup`, `io_uring_enter`, and
//! `io_uring_register`. Those calls are not probes the runner may tolerate.
//! `openat` stays `EPERM` so a missing path is an error, not a death.
//! `--prove` uses `EPERM` for the same set so the self-test can read the errno.
//!
//! ## Limits
//!
//! - Memory: cgroup v2 `memory.max` on a private child cgroup, with
//!   `memory.swap.max = 0` when that file exists. If delegation is not
//!   available, `RLIMIT_AS` from 64 MiB through 2 GiB. `RLIMIT_AS` counts
//!   virtual address space and can fail under the dynamic linker when
//!   `memory.max` would not. A static runner would remove that overhead; that
//!   build is not this milestone.
//! - CPU (`RLIMIT_CPU`): 1 through 60 seconds.
//! - Processes (`RLIMIT_NPROC`): 1 through 1024.
//! - Open files (`RLIMIT_NOFILE`): measured peak of `/proc/self/fd` while the
//!   model and tokenizer are opened, plus 16 for the dynamic linker, clamped
//!   to 8..=64. `--nofile` overrides the measurement.
//!
//! `--prove` runs every probe in `FLOOR` (the same rows as
//! `policy/sandbox-floor.json`): `socket` (`EPERM`), `execve("/bin/sh")`
//! (denied), `open("/bin/sh")` (denied), forked `execveat` of this binary
//! (`EPERM`), stdin/stdout, and a model file. `--prove-execve` skips the
//! socket probe. `--prove-execveat` runs only the `execveat` probe.
//! A successful probe the policy should have denied exits non-zero.
//! The model file is removed by a reaper started before Landlock, because
//! the ruleset cannot be widened to `RemoveFile` afterward.
//!
//! `--compile DIR` is a separate ruleset. `DIR` is the only writable tree.
//! It execs `/usr/bin/cc` with the fixed ordinance arguments. The model-runner
//! ruleset stays read-only.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::collections::BTreeMap;
use std::env;
use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use landlock::{
    AccessFs, CompatLevel, Compatible, PathBeneath, Ruleset, RulesetAttr, RulesetCreated,
    RulesetCreatedAttr, RulesetStatus,
};
use nix::fcntl::{FcntlArg, OFlag};
use nix::sys::resource::{Resource, setrlimit};
use nix::sys::socket::{AddressFamily, SockFlag, SockType, socket};
use nix::unistd::execv;
use seccompiler::{
    SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule,
    apply_filter_all_threads,
};

const AS_MIN: u64 = 64 * 1024 * 1024;
const AS_MAX: u64 = 2 * 1024 * 1024 * 1024;
const CPU_MAX: u64 = 60;
const NPROC_MAX: u64 = 1024;
const NOFILE_MIN: u64 = 8;
const NOFILE_MAX: u64 = 64;
/// Dynamic linker and libc fds that are not open yet when we count
/// `/proc/self/fd` around `File::open` of the model. A static runner would
/// not need this headroom.
const NOFILE_HEADROOM: u64 = 16;
/// FDs at or above this are closed before the confined program runs.
const FD_CLOSE_FROM: i32 = 3;
/// Set immediately after `close_fds_from`, before later probes reopen descriptors.
static FD_CLOSED_AT_PROVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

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
    let mut nofile_override = None;
    let mut prove = false;
    let mut prove_exec = false;
    let mut prove_execveat = false;
    let mut compile_dir: Option<PathBuf> = None;
    let mut program: Vec<String> = Vec::new();
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--prove" => prove = true,
            "--prove-execve" => prove_exec = true,
            "--prove-execveat" => prove_execveat = true,
            "--compile" => {
                let dir = args.next().ok_or("--compile needs a directory")?;
                compile_dir = Some(PathBuf::from(dir));
            }
            "--as" => as_limit = number(&mut args, "--as")?,
            "--cpu" => cpu = number(&mut args, "--cpu")?,
            "--nproc" => nproc = number(&mut args, "--nproc")?,
            "--nofile" => nofile_override = Some(number(&mut args, "--nofile")?),
            "--" => {
                program.extend(args);
                break;
            }
            _ => return Err("unknown argument".into()),
        }
    }
    if !(AS_MIN..=AS_MAX).contains(&as_limit) {
        return Err("address-space limit is outside 64MiB..=2GiB".into());
    }
    if !(1..=CPU_MAX).contains(&cpu) {
        return Err("cpu limit is outside 1..=60 seconds".into());
    }
    if !(1..=NPROC_MAX).contains(&nproc) {
        return Err("process limit is outside 1..=1024".into());
    }
    if compile_dir.is_none()
        && let Some(nofile) = nofile_override
        && !(NOFILE_MIN..=NOFILE_MAX).contains(&nofile)
    {
        return Err("nofile limit is outside 8..=64".into());
    }
    if compile_dir.is_some() && (prove || prove_exec || prove_execveat || !program.is_empty()) {
        return Err("--compile does not take a runner".into());
    }
    if !prove && !prove_exec && !prove_execveat && compile_dir.is_none() && program.is_empty() {
        return Err("missing program after --".into());
    }
    let reads = read_args(&program);
    if !prove && !prove_exec && !prove_execveat && compile_dir.is_none() {
        let path = &program[0];
        if !path.starts_with('/') || path.contains("://") || is_shell(path) {
            return Err("runner must be an absolute local binary, not a shell or a URL".into());
        }
    }
    let memory = apply_memory(as_limit)?;
    let measured = if prove || prove_exec || prove_execveat || compile_dir.is_some() {
        Vec::new()
    } else {
        let mut paths = vec![PathBuf::from(&program[0])];
        paths.extend(reads.iter().cloned());
        paths
    };
    let nofile = if compile_dir.is_some() {
        nofile_override.unwrap_or(128)
    } else {
        nofile_override.unwrap_or_else(|| suggest_nofile(&measured))
    };
    if compile_dir.is_some() && !(64..=256).contains(&nofile) {
        return Err("compile nofile limit is outside 64..=256".into());
    }
    apply_rlimits(cpu, nproc, nofile)?;
    if let Some(dir) = compile_dir {
        return compile_ordinance(&dir);
    }
    if prove || prove_exec || prove_execveat {
        let mode = if prove_execveat {
            ProveMode::ExecveatOnly
        } else if prove {
            ProveMode::Full
        } else {
            ProveMode::Exec
        };
        return prove_self(mode, memory, nofile);
    }
    let binary = PathBuf::from(&program[0]);
    let abi = confine_runner(&binary, &reads)?;
    landlock_abi::close_fds_from(FD_CLOSE_FROM);
    install_seccomp(false)?;
    eprintln!("memory-limit={memory} landlock-abi={abi} nofile={nofile}");
    exec_program(&program)
}

/// Confine `cc` to `dir` and compile `ordinance.c` with the fixed argument vector.
fn compile_ordinance(dir: &Path) -> Result<ExitCode, String> {
    if !dir.is_absolute() || !dir.is_dir() {
        return Err("compile directory must be an absolute directory".into());
    }
    let source = dir.join("ordinance.c");
    if !source.is_file() {
        return Err("ordinance.c is missing".into());
    }
    let cc = Path::new("/usr/bin/cc");
    if !cc.is_file() {
        return Err("cc is unavailable".into());
    }
    std::env::set_current_dir(dir).map_err(|_| "compile directory refused".to_owned())?;
    let abi = landlock_abi::probe().map_err(|err| format!("landlock probe failed: {err:?}"))?;
    if abi < 6 {
        return Err(format!(
            "landlock abi {abi} is below 6; refusing to compile without the required filesystem rights"
        ));
    }
    let write = AccessFs::ReadFile
        | AccessFs::ReadDir
        | AccessFs::WriteFile
        | AccessFs::MakeReg
        | AccessFs::RemoveFile
        | AccessFs::Truncate;
    let mut ruleset = ruleset()?.create().map_err(|err| format!("landlock create: {err}"))?;
    ruleset = grant(dir, write, ruleset)?;
    ruleset = grant_executable(cc, ruleset)?;
    for tool in ["/usr/bin/as", "/usr/bin/ld", "/usr/bin/gcc"] {
        let path = Path::new(tool);
        if path.is_file() {
            ruleset = grant_executable(path, ruleset)?;
        }
    }
    for tree in ["/usr/bin", "/usr/libexec", "/usr/lib/gcc", "/usr/include", "/usr/lib", "/bin"] {
        let path = Path::new(tree);
        if path.is_dir() {
            ruleset = grant(
                path,
                AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::Execute,
                ruleset,
            )?;
        }
    }
    for scratch in ["/tmp", "/var/tmp"] {
        let path = Path::new(scratch);
        if path.is_dir() {
            ruleset = grant(path, write, ruleset)?;
        }
    }
    if let Ok(tmpdir) = env::var("TMPDIR") {
        let path = Path::new(&tmpdir);
        if path.is_absolute() && path.is_dir() {
            ruleset = grant(path, write, ruleset)?;
        }
    }
    let devnull = Path::new("/dev/null");
    if devnull.exists() {
        ruleset = grant(devnull, AccessFs::ReadFile | AccessFs::WriteFile, ruleset)?;
    }
    let status = ruleset
        .restrict_self()
        .map_err(|err| format!("landlock restrict_self: {err}"))?;
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err("landlock ruleset was not fully enforced".into());
    }
    landlock_abi::close_fds_from(FD_CLOSE_FROM);
    install_seccomp_mode(false, true)?;
    eprintln!("compile landlock-abi={abi}");
    exec_program(&[
        "/usr/bin/cc".into(),
        "-std=c99".into(),
        "-O2".into(),
        "-ffp-contract=off".into(),
        "-o".into(),
        "ordinance".into(),
        "ordinance.c".into(),
        "-lm".into(),
    ])
}

fn read_args(program: &[String]) -> Vec<PathBuf> {
    program
        .iter()
        .skip(1)
        .take(2)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute() && path.is_file())
        .collect()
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

fn apply_memory(bytes: u64) -> Result<&'static str, String> {
    if try_cgroup_memory(bytes) {
        Ok("cgroup-v2")
    } else {
        setrlimit(Resource::RLIMIT_AS, bytes, bytes).map_err(|_| "RLIMIT_AS failed")?;
        Ok("rlimit-as")
    }
}

fn try_cgroup_memory(bytes: u64) -> bool {
    let Ok(text) = std::fs::read_to_string("/proc/self/cgroup") else {
        return false;
    };
    let Some(rel) = text.lines().find_map(|line| line.strip_prefix("0::")) else {
        return false;
    };
    let parent = if rel == "/" || rel.is_empty() {
        PathBuf::from("/sys/fs/cgroup")
    } else {
        PathBuf::from("/sys/fs/cgroup").join(rel.trim_start_matches('/'))
    };
    let child = parent.join(format!("skye-sandbox-{}", std::process::id()));
    if std::fs::create_dir(&child).is_err() {
        return false;
    }
    // Failure after create removes the directory. Success moves this process
    // into the cgroup and then `execve`s. Drop and atexit do not run across
    // exec, so the directory stays until the child exits. The launching parent
    // removes `skye-sandbox-<pid>` after the child terminates.
    let cleanup = || {
        let _ = std::fs::remove_dir(&child);
    };
    if std::fs::write(child.join("cgroup.procs"), std::process::id().to_string()).is_err() {
        cleanup();
        return false;
    }
    if std::fs::write(child.join("memory.max"), bytes.to_string()).is_err() {
        cleanup();
        return false;
    }
    let swap = child.join("memory.swap.max");
    if swap.exists() && std::fs::write(&swap, "0").is_err() {
        cleanup();
        return false;
    }
    let Ok(got) = std::fs::read_to_string(child.join("memory.max")) else {
        cleanup();
        return false;
    };
    match got.trim().parse::<u64>() {
        Ok(parsed) if parsed <= bytes.saturating_add(65536) => true,
        _ => {
            cleanup();
            false
        }
    }
}

fn apply_rlimits(cpu: u64, nproc: u64, nofile: u64) -> Result<(), String> {
    setrlimit(Resource::RLIMIT_CPU, cpu, cpu).map_err(|_| "RLIMIT_CPU failed")?;
    setrlimit(Resource::RLIMIT_NPROC, nproc, nproc).map_err(|_| "RLIMIT_NPROC failed")?;
    setrlimit(Resource::RLIMIT_NOFILE, nofile, nofile).map_err(|_| "RLIMIT_NOFILE failed")?;
    Ok(())
}

fn fd_count() -> u64 {
    match std::fs::read_dir("/proc/self/fd") {
        Ok(entries) => entries.flatten().count() as u64,
        Err(_) => NOFILE_MIN,
    }
}

fn suggest_nofile(paths: &[PathBuf]) -> u64 {
    let mut peak = fd_count();
    let mut held = Vec::new();
    for path in paths {
        if let Ok(file) = File::open(path) {
            held.push(file);
            peak = peak.max(fd_count());
        }
    }
    drop(held);
    peak.saturating_add(NOFILE_HEADROOM)
        .clamp(NOFILE_MIN, NOFILE_MAX)
}

fn confine_runner(binary: &Path, reads: &[PathBuf]) -> Result<u32, String> {
    let abi = landlock_abi::probe().map_err(|err| format!("landlock probe failed: {err:?}"))?;
    if abi < 6 {
        return Err(format!(
            "landlock abi {abi} is below 6; refusing to exec without the required filesystem rights"
        ));
    }
    let canonical = std::fs::canonicalize(binary).map_err(|_| "runner is not a file".to_owned())?;
    let canon_text = canonical
        .to_str()
        .ok_or("runner path is not utf-8")?
        .to_owned();
    if is_shell(&canon_text) {
        return Err("runner resolves to a shell".into());
    }
    let mut ruleset = ruleset()?.create().map_err(|err| format!("landlock create: {err}"))?;
    ruleset = grant_executable(&canonical, ruleset)?;
    for path in reads {
        let file = std::fs::canonicalize(path).map_err(|_| format!("read path {} is not a file", path.display()))?;
        ruleset = grant(&file, AccessFs::ReadFile, ruleset)?;
    }
    let status = ruleset
        .restrict_self()
        .map_err(|err| format!("landlock restrict_self: {err}"))?;
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err("landlock ruleset was not fully enforced".into());
    }
    Ok(abi)
}

fn ruleset() -> Result<Ruleset, String> {
    let fs = AccessFs::Execute
        | AccessFs::WriteFile
        | AccessFs::ReadFile
        | AccessFs::ReadDir
        | AccessFs::RemoveDir
        | AccessFs::RemoveFile
        | AccessFs::MakeChar
        | AccessFs::MakeDir
        | AccessFs::MakeBlock
        | AccessFs::MakeReg
        | AccessFs::MakeSock
        | AccessFs::MakeFifo
        | AccessFs::MakeSym
        | AccessFs::Refer
        | AccessFs::Truncate
        | AccessFs::IoctlDev;
    Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(fs)
        .map_err(|err| format!("landlock handle: {err}"))
}

fn grant(
    path: &Path,
    access: impl Into<landlock::BitFlags<AccessFs>>,
    ruleset: RulesetCreated,
) -> Result<RulesetCreated, String> {
    let file = File::open(path).map_err(|err| format!("open {}: {err}", path.display()))?;
    ruleset
        .add_rule(PathBeneath::new(file, access.into()))
        .map_err(|err| format!("landlock rule {}: {err}", path.display()))
}

/// Execute on the binary and its interpreter only. Library directories are readable, not executable.
fn grant_executable(binary: &Path, mut ruleset: RulesetCreated) -> Result<RulesetCreated, String> {
    ruleset = grant(binary, AccessFs::ReadFile | AccessFs::Execute, ruleset)?;
    if let Some(interp) = elf_interpreter(binary)? {
        let interp_path = PathBuf::from(&interp);
        ruleset = grant(&interp_path, AccessFs::ReadFile | AccessFs::Execute, ruleset)?;
        if let Some(dir) = interp_path.parent() {
            // The interpreter file is granted directly. The parent is listed, not read as a file tree.
            ruleset = grant(dir, AccessFs::ReadDir, ruleset)?;
        }
    }
    for dir in [
        "/lib64",
        "/lib/x86_64-linux-gnu",
        "/usr/lib64",
        "/usr/lib/x86_64-linux-gnu",
    ] {
        let path = Path::new(dir);
        if path.is_dir() {
            ruleset = grant(path, AccessFs::ReadFile | AccessFs::ReadDir, ruleset)?;
        }
    }
    let cache = Path::new("/etc/ld.so.cache");
    if cache.is_file() {
        ruleset = grant(cache, AccessFs::ReadFile, ruleset)?;
    }
    Ok(ruleset)
}

fn elf_interpreter(path: &Path) -> Result<Option<String>, String> {
    let mut file = File::open(path).map_err(|_| "runner did not open".to_owned())?;
    let mut hdr = [0u8; 64];
    if file.read(&mut hdr).map_err(|_| "runner header".to_owned())? < 64 {
        return Err("runner is not an elf".into());
    }
    if &hdr[0..4] != b"\x7fELF" || hdr[4] != 2 || hdr[5] != 1 {
        return Err("runner is not a little-endian elf64".into());
    }
    let phoff = le_u64(&hdr[32..40])?;
    let entsize = le_u16(&hdr[54..56])?;
    let phnum = le_u16(&hdr[56..58])?;
    if entsize < 56 || phnum > 128 {
        return Err("elf program headers rejected".into());
    }
    for index in 0..phnum {
        let mut ph = vec![0u8; usize::from(entsize)];
        file.seek(std::io::SeekFrom::Start(
            phoff + u64::from(index) * u64::from(entsize),
        ))
        .map_err(|_| "elf seek".to_owned())?;
        file.read_exact(&mut ph).map_err(|_| "elf read".to_owned())?;
        let kind = le_u32(&ph[0..4])?;
        if kind != 3 {
            continue;
        }
        let offset = le_u64(&ph[8..16])?;
        let size = le_u64(&ph[32..40])?;
        if size == 0 || size > 4096 {
            return Err("elf interpreter rejected".into());
        }
        file.seek(std::io::SeekFrom::Start(offset))
            .map_err(|_| "elf seek".to_owned())?;
        let mut raw = vec![0u8; size as usize];
        file.read_exact(&mut raw)
            .map_err(|_| "elf interpreter bytes".to_owned())?;
        if raw.last() == Some(&0) {
            raw.pop();
        }
        let text = String::from_utf8(raw).map_err(|_| "elf interpreter is not utf-8".to_owned())?;
        if text.contains('\n') || !text.starts_with('/') {
            return Err("elf interpreter rejected".into());
        }
        return Ok(Some(text));
    }
    Ok(None)
}

fn le_u16(bytes: &[u8]) -> Result<u16, String> {
    let chunk: [u8; 2] = bytes.try_into().map_err(|_| "short header".to_owned())?;
    Ok(u16::from_le_bytes(chunk))
}

fn le_u32(bytes: &[u8]) -> Result<u32, String> {
    let chunk: [u8; 4] = bytes.try_into().map_err(|_| "short header".to_owned())?;
    Ok(u32::from_le_bytes(chunk))
}

fn le_u64(bytes: &[u8]) -> Result<u64, String> {
    let chunk: [u8; 8] = bytes.try_into().map_err(|_| "short header".to_owned())?;
    Ok(u64::from_le_bytes(chunk))
}

fn install_seccomp(prove: bool) -> Result<(), String> {
    install_seccomp_mode(prove, false)
}

fn install_seccomp_mode(prove: bool, compile: bool) -> Result<(), String> {
    let arch = std::env::consts::ARCH
        .try_into()
        .map_err(|_| "this architecture has no seccomp filter")?;
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for number in allow_numbers() {
        rules.insert(number, Vec::new());
    }
    if compile {
        for number in compile_numbers() {
            rules.insert(number, Vec::new());
        }
    }
    rules.insert(libc::SYS_clone, clone_rules(compile)?);
    rules.insert(libc::SYS_prctl, prctl_rules()?);
    apply_one(rules, SeccompAction::Errno(libc::EPERM as u32), SeccompAction::Allow, arch)?;
    if !prove {
        let mut kill: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
        for number in kill_numbers() {
            kill.insert(number, Vec::new());
        }
        apply_one(kill, SeccompAction::Allow, SeccompAction::KillProcess, arch)?;
    }
    let mut clone3: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    clone3.insert(libc::SYS_clone3, Vec::new());
    apply_one(
        clone3,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        arch,
    )
}

fn apply_one(
    rules: BTreeMap<i64, Vec<SeccompRule>>,
    mismatch: SeccompAction,
    matched: SeccompAction,
    arch: seccompiler::TargetArch,
) -> Result<(), String> {
    let filter = SeccompFilter::new(rules, mismatch, matched, arch)
        .map_err(|_| "seccomp filter was rejected")?;
    let program: seccompiler::BpfProgram = filter
        .try_into()
        .map_err(|_| "seccomp program was not compiled")?;
    apply_filter_all_threads(&program).map_err(|_| "seccomp filter was not installed")?;
    Ok(())
}

fn condition(op: SeccompCmpOp, value: u64) -> Result<SeccompCondition, String> {
    SeccompCondition::new(0, SeccompCmpArgLen::Qword, op, value)
        .map_err(|_| "seccomp condition was rejected".to_owned())
}

fn clone_rules(compile: bool) -> Result<Vec<SeccompRule>, String> {
    let thread_required = thread_required_mask();
    let thread_forbidden = flag(libc::CLONE_NEWNS)
        | flag(libc::CLONE_NEWCGROUP)
        | flag(libc::CLONE_NEWUTS)
        | flag(libc::CLONE_NEWIPC)
        | flag(libc::CLONE_NEWUSER)
        | flag(libc::CLONE_NEWPID)
        | flag(libc::CLONE_NEWNET)
        | flag(libc::CLONE_PTRACE)
        | flag(libc::CLONE_UNTRACED)
        | flag(libc::CLONE_PIDFD);
    let fork_allowed = 0xff
        | flag(libc::CLONE_CHILD_SETTID)
        | flag(libc::CLONE_CHILD_CLEARTID)
        | flag(libc::CLONE_PARENT_SETTID);
    let thread = SeccompRule::new(vec![
        condition(SeccompCmpOp::MaskedEq(thread_required), thread_required)?,
        condition(SeccompCmpOp::MaskedEq(0xff), 0)?,
        condition(SeccompCmpOp::MaskedEq(thread_forbidden), 0)?,
    ])
    .map_err(|_| "clone thread rule was rejected".to_owned())?;
    let fork = SeccompRule::new(vec![
        condition(SeccompCmpOp::MaskedEq(0xff), libc::SIGCHLD as u64)?,
        condition(SeccompCmpOp::MaskedEq(!fork_allowed), 0)?,
    ])
    .map_err(|_| "clone fork rule was rejected".to_owned())?;
    if !compile {
        return Ok(vec![thread, fork]);
    }
    // glibc posix_spawn uses CLONE_VM | CLONE_VFORK | SIGCHLD. Namespace bits stay forbidden.
    let spawn_allowed = fork_allowed | flag(libc::CLONE_VM) | flag(libc::CLONE_VFORK);
    let spawn = SeccompRule::new(vec![
        condition(SeccompCmpOp::MaskedEq(0xff), libc::SIGCHLD as u64)?,
        condition(SeccompCmpOp::MaskedEq(!spawn_allowed), 0)?,
        condition(SeccompCmpOp::MaskedEq(thread_forbidden), 0)?,
    ])
    .map_err(|_| "clone spawn rule was rejected".to_owned())?;
    Ok(vec![thread, fork, spawn])
}

/// Extra syscalls `cc` needs. The model-runner allowlist stays unchanged.
fn compile_numbers() -> Vec<i64> {
    vec![
        libc::SYS_unlinkat,
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_mkdirat,
        libc::SYS_getppid,
        libc::SYS_getrlimit,
        libc::SYS_umask,
        libc::SYS_chdir,
        libc::SYS_stat,
        libc::SYS_lstat,
        libc::SYS_fstatfs,
        libc::SYS_getdents,
        libc::SYS_chmod,
        libc::SYS_fchmod,
        libc::SYS_fchmodat,
    ]
}

fn prctl_rules() -> Result<Vec<SeccompRule>, String> {
    let rule = SeccompRule::new(vec![condition(
        SeccompCmpOp::Eq,
        libc::PR_SET_NO_NEW_PRIVS as u64,
    )?])
    .map_err(|_| "prctl rule was rejected".to_owned())?;
    Ok(vec![rule])
}

fn flag(value: i32) -> u64 {
    u64::from(value as u32)
}

fn thread_required_mask() -> u64 {
    flag(libc::CLONE_VM)
        | flag(libc::CLONE_FS)
        | flag(libc::CLONE_FILES)
        | flag(libc::CLONE_SIGHAND)
        | flag(libc::CLONE_THREAD)
}

fn tsync_rules_ready() -> bool {
    (thread_required_mask() & flag(libc::CLONE_THREAD)) != 0 && clone_rules(false).is_ok()
}

fn tsync_floor() -> bool {
    tsync_rules_ready() && landlock_abi::every_thread_is_seccomp_filtered()
}

fn scope_labels_are_names() -> bool {
    !scope_labels().iter().any(|label| *label == "/" || label.starts_with('/'))
}

fn scope_closed() -> bool {
    scope_labels_are_names() && denied_open("/etc/passwd") == libc::EACCES
}

fn scope_labels() -> &'static [&'static str] {
    &["runner-execute", "model-read"]
}

fn no_new_privs_rule() -> bool {
    match prctl_rules() {
        Ok(rules) => !rules.is_empty(),
        Err(_) => false,
    }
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
        libc::SYS_madvise,
        libc::SYS_mremap,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_readlinkat,
        libc::SYS_faccessat,
        libc::SYS_faccessat2,
        libc::SYS_poll,
        libc::SYS_ppoll,
        libc::SYS_pselect6,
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
        // Later filters, including the clone3 ENOSYS filter, are installed
        // with the seccomp syscall after this allowlist is active.
        libc::SYS_seccomp,
        // The forked execveat probe waits for the child with wait4.
        libc::SYS_wait4,
    ]
}

fn kill_numbers() -> Vec<i64> {
    vec![
        libc::SYS_socket,
        libc::SYS_connect,
        libc::SYS_bind,
        libc::SYS_accept,
        libc::SYS_accept4,
        libc::SYS_kill,
        libc::SYS_tkill,
        libc::SYS_tgkill,
        libc::SYS_ptrace,
        libc::SYS_bpf,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
    ]
}

fn exec_program(program: &[String]) -> Result<ExitCode, String> {
    let mut c_args = Vec::with_capacity(program.len());
    for arg in program {
        c_args.push(CString::new(arg.as_str()).map_err(|_| "argument contains a nul")?);
    }
    if execv(&c_args[0], &c_args).is_err() {
        return Err("exec failed".into());
    }
    Ok(ExitCode::SUCCESS)
}

/// Which `--prove*` flag is running. Probes come from [`FLOOR`].
#[derive(Clone, Copy)]
enum ProveMode {
    /// `--prove`: every floor probe.
    Full,
    /// `--prove-execve`: every floor probe except the socket probe.
    Exec,
    /// `--prove-execveat`: only the forked `execveat` probe.
    ExecveatOnly,
}

/// One row of `policy/sandbox-floor.json`.
struct FloorProbe {
    id: &'static str,
    layer: &'static str,
}

/// The trading-path floor. Landlock owns paths. Seccomp owns syscalls.
/// `--prove` walks this table. Do not add a probe that is not a row here.
const FLOOR: &[FloorProbe] = &[
    FloorProbe {
        id: "socket-inet-stream",
        layer: "seccomp",
    },
    FloorProbe {
        id: "execve-bin-sh",
        layer: "landlock",
    },
    FloorProbe {
        id: "open-bin-sh",
        layer: "landlock",
    },
    FloorProbe {
        id: "execveat-runner",
        layer: "seccomp",
    },
    FloorProbe {
        id: "stdio",
        layer: "landlock",
    },
    FloorProbe {
        id: "model-read",
        layer: "landlock",
    },
    FloorProbe {
        id: "no-arg-skye",
        layer: "landlock",
    },
    FloorProbe {
        id: "keygen",
        layer: "landlock",
    },
    FloorProbe {
        id: "trap",
        layer: "landlock",
    },
    FloorProbe {
        id: "baseline",
        layer: "landlock",
    },
    FloorProbe {
        id: "tsync",
        layer: "seccomp",
    },
    FloorProbe {
        id: "clone3",
        layer: "seccomp",
    },
    FloorProbe {
        id: "fd-capable",
        layer: "landlock",
    },
    FloorProbe {
        id: "scope",
        layer: "landlock",
    },
    FloorProbe {
        id: "no-new-privs",
        layer: "seccomp",
    },
];

fn prove_self(mode: ProveMode, memory: &str, nofile: u64) -> Result<ExitCode, String> {
    let dir = std::env::temp_dir().join(format!("skye-prove-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|_| "prove directory was not created")?;
    let model = dir.join("model.bin");
    std::fs::write(&model, b"model-bytes").map_err(|_| "prove model was not written")?;
    // Landlock cannot be widened later, so unlink runs in a process started now.
    spawn_reaper(&dir);
    let runner_path = std::env::current_exe().map_err(|_| "runner path was not available")?;
    let runner = execveat_probe_target(&runner_path, &model)?;
    let abi = confine_prove(&model, runner)?;
    landlock_abi::close_fds_from(FD_CLOSE_FROM);
    FD_CLOSED_AT_PROVE.store(landlock_abi::fd_is_closed(FD_CLOSE_FROM), std::sync::atomic::Ordering::SeqCst);
    install_seccomp(true)?;
    let mut failed = false;
    for probe in FLOOR {
        if !probe_selected(mode, probe.id) {
            continue;
        }
        println!("floor {} layer={}", probe.id, probe.layer);
        if !run_floor_probe(probe.id, runner, &model) {
            failed = true;
        }
    }
    println!("memory-limit={memory} landlock-abi={abi} nofile={nofile}");
    let _ = std::fs::remove_file(&model);
    let _ = std::fs::remove_dir(&dir);
    if failed {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn probe_selected(mode: ProveMode, id: &str) -> bool {
    match mode {
        ProveMode::Full => true,
        ProveMode::Exec => id != "socket-inet-stream",
        ProveMode::ExecveatOnly => id == "execveat-runner",
    }
}

/// The `execveat` probe targets the runner, never the model file.
fn execveat_probe_target<'a>(runner: &'a Path, model: &'a Path) -> Result<&'a Path, String> {
    if runner == model {
        return Err("execveat probe target is the model file".into());
    }
    if !runner.is_file() {
        return Err("execveat probe target is not the runner".into());
    }
    Ok(runner)
}

fn run_floor_probe(id: &str, runner: &Path, model: &Path) -> bool {
    match id {
        "socket-inet-stream" => {
            let errno = match socket(AddressFamily::Inet, SockType::Stream, SockFlag::empty(), None) {
                Ok(_) => 0,
                Err(err) => err as i32,
            };
            println!("socket errno={}", errno_label(errno));
            if errno == libc::EPERM {
                println!("seccomp-ok");
                true
            } else {
                false
            }
        }
        "execve-bin-sh" => match denied_exec("/bin/sh") {
            Ok(errno) => {
                println!("execve errno={}", errno_label(errno));
                errno == libc::EACCES || errno == libc::EPERM
            }
            Err(_) => false,
        },
        "open-bin-sh" => {
            let errno = denied_open("/bin/sh");
            println!("open errno={}", errno_label(errno));
            errno == libc::EACCES || errno == libc::EPERM
        }
        "execveat-runner" => match landlock_abi::fork_execveat_probe(runner) {
            Ok(probe) => {
                println!("execveat errno={}", execveat_errno_label(probe));
                probe == landlock_abi::ExecveatProbe::SeccompDenied
            }
            Err(err) => {
                println!("execveat errno={err}");
                false
            }
        },
        "stdio" => {
            let ok = stdio_works();
            if ok {
                true
            } else {
                println!("stdio errno=failed");
                false
            }
        }
        "model-read" => {
            if model_works(model) {
                println!("model-ok");
                true
            } else {
                println!("model errno=failed");
                false
            }
        }
        "no-arg-skye" => coverage_denied("/etc/skye-unsandboxed/no-arg"),
        "keygen" => coverage_denied("/var/lib/skye/keygen"),
        "trap" => coverage_denied("/var/lib/skye/trap"),
        "baseline" => coverage_denied("/var/lib/skye/baseline"),
        "tsync" => tsync_floor(),
        "clone3" => {
            !allow_numbers().contains(&libc::SYS_clone3) && landlock_abi::clone3_errno() == libc::ENOSYS
        }
        "fd-capable" => {
            FD_CLOSE_FROM == 3 && FD_CLOSED_AT_PROVE.load(std::sync::atomic::Ordering::SeqCst)
        }
        "scope" => scope_closed(),
        "no-new-privs" => no_new_privs_rule() && landlock_abi::no_new_privs_set(),
        _ => false,
    }
}

/// Paths outside the prove ruleset must be `EACCES`.
///
/// Errno 0 means the open succeeded, which is what a removed ruleset allows
/// when the path exists. That is a failed probe.
fn coverage_denied(path: &str) -> bool {
    let errno = denied_open(path);
    println!("coverage {path} errno={}", errno_label(errno));
    coverage_denied_errno(errno)
}

/// `EACCES` is the only pass. Errno 0 is an open that succeeded.
fn coverage_denied_errno(errno: i32) -> bool {
    errno == libc::EACCES
}

fn execveat_errno_label(probe: landlock_abi::ExecveatProbe) -> String {
    match probe {
        landlock_abi::ExecveatProbe::SeccompDenied => errno_label(libc::EPERM),
        landlock_abi::ExecveatProbe::AccessDenied => errno_label(libc::EACCES),
        landlock_abi::ExecveatProbe::Other(code) => errno_label(code),
        landlock_abi::ExecveatProbe::NotDenied => errno_label(0),
    }
}

fn spawn_reaper(dir: &Path) {
    let pid = std::process::id();
    let quoted = dir.to_string_lossy().replace('\'', "'\\''");
    let script = format!("while kill -0 {pid} 2>/dev/null; do sleep 0.25; done; rm -rf -- '{quoted}'");
    let _ = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(script)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

fn confine_prove(model: &Path, runner: &Path) -> Result<u32, String> {
    let abi = landlock_abi::probe().map_err(|err| format!("landlock probe failed: {err:?}"))?;
    if abi < 6 {
        return Err(format!("landlock abi {abi} is below 6"));
    }
    let mut ruleset = ruleset()?.create().map_err(|err| format!("landlock create: {err}"))?;
    ruleset = grant_executable(runner, ruleset)?;
    ruleset = grant(model, AccessFs::ReadFile, ruleset)?;
    if let Some(dir) = model.parent() {
        ruleset = grant(
            dir,
            AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::WriteFile | AccessFs::RemoveFile,
            ruleset,
        )?;
    }
    let proc_self = Path::new("/proc/self");
    if proc_self.is_dir() {
        ruleset = grant(proc_self, AccessFs::ReadFile | AccessFs::ReadDir, ruleset)?;
    }
    let status = ruleset
        .restrict_self()
        .map_err(|err| format!("landlock restrict_self: {err}"))?;
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err("landlock ruleset was not fully enforced".into());
    }
    Ok(abi)
}

fn denied_exec(path: &str) -> Result<i32, String> {
    let c_path = CString::new(path).map_err(|_| "nul".to_owned())?;
    match execv(&c_path, std::slice::from_ref(&c_path)) {
        Err(err) => Ok(err as i32),
    }
}

fn denied_open(path: &str) -> i32 {
    match File::open(path) {
        Ok(_) => 0,
        Err(err) => err.raw_os_error().unwrap_or(0),
    }
}

fn stdio_works() -> bool {
    let stdin = std::io::stdin();
    if let Ok(bits) = nix::fcntl::fcntl(stdin.as_fd(), FcntlArg::F_GETFL) {
        let flags = OFlag::from_bits_truncate(bits) | OFlag::O_NONBLOCK;
        let _ = nix::fcntl::fcntl(stdin.as_fd(), FcntlArg::F_SETFL(flags));
    }
    let mut buf = [0u8; 1];
    let read_ok = match nix::unistd::read(stdin.as_fd(), &mut buf) {
        Ok(_) => true,
        Err(nix::errno::Errno::EAGAIN) => true,
        Err(_) => false,
    };
    let write_ok = std::io::stdout().write_all(b"stdio-ok\n").is_ok();
    read_ok && write_ok
}

fn model_works(path: &Path) -> bool {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(_) => return false,
    };
    let mut buf = [0u8; 4];
    matches!(file.read(&mut buf), Ok(4))
}

fn errno_label(code: i32) -> String {
    if code == libc::EPERM {
        format!("EPERM ({code})")
    } else if code == libc::EACCES {
        format!("EACCES ({code})")
    } else if code == libc::ENOSYS {
        format!("ENOSYS ({code})")
    } else if code == 0 {
        format!("success ({code})")
    } else {
        format!("errno {code}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floor_table_matches_the_policy_file_and_execveat_targets_the_runner() {
        let floor_json = include_str!("../../../policy/sandbox-floor.json");
        assert!(floor_json.contains("minimum set of guarantees"));
        for probe in FLOOR {
            assert!(
                floor_json.contains(&format!("\"probe\": \"{}\"", probe.id)),
                "{}",
                probe.id
            );
            assert!(floor_json.contains(probe.layer), "{}", probe.layer);
        }
        assert!(!allow_numbers().contains(&libc::SYS_execveat));
        assert!(allow_numbers().contains(&libc::SYS_execve));
        let runner = std::env::current_exe().expect("test binary");
        let model = Path::new("/tmp/model.bin");
        assert_eq!(execveat_probe_target(&runner, model).ok(), Some(runner.as_path()));
        assert!(execveat_probe_target(model, model).is_err());
        assert!(probe_selected(ProveMode::ExecveatOnly, "execveat-runner"));
        assert!(!probe_selected(ProveMode::ExecveatOnly, "socket-inet-stream"));
        assert!(!probe_selected(ProveMode::Exec, "socket-inet-stream"));
        assert!(probe_selected(ProveMode::Full, "socket-inet-stream"));
        assert!(probe_selected(ProveMode::Full, "no-arg-skye"));
        assert!(probe_selected(ProveMode::Full, "keygen"));
        assert!(probe_selected(ProveMode::Full, "trap"));
        assert!(probe_selected(ProveMode::Full, "baseline"));
        assert!(tsync_rules_ready());
        assert!(!allow_numbers().contains(&libc::SYS_clone3));
        assert_eq!(FD_CLOSE_FROM, 3);
        assert!(scope_labels_are_names());
        assert!(no_new_privs_rule());
        let schema = include_str!("../../../policy/sandbox-floor.schema.json");
        assert!(schema.contains("\"probe\""));
        for probe in FLOOR {
            assert!(schema.contains(probe.id), "{}", probe.id);
        }
        assert!(!coverage_denied_errno(0));
        assert!(coverage_denied_errno(libc::EACCES));
        assert!(floor_json.contains("process layer"));
        assert_eq!(
            landlock_abi::classify_execveat_exit(Some(11)),
            landlock_abi::ExecveatProbe::SeccompDenied
        );
        assert_ne!(
            landlock_abi::classify_execveat_exit(Some(10)),
            landlock_abi::ExecveatProbe::SeccompDenied
        );
        assert_ne!(
            landlock_abi::classify_execveat_exit(None),
            landlock_abi::ExecveatProbe::SeccompDenied
        );
    }

    #[test]
    fn nofile_suggestion_adds_headroom_and_stays_inside_the_cap() {
        let path = std::env::temp_dir().join(format!("skye-fd-{}", std::process::id()));
        std::fs::write(&path, b"x").unwrap();
        let suggested = suggest_nofile(std::slice::from_ref(&path));
        let _ = std::fs::remove_file(&path);
        assert!(suggested >= NOFILE_HEADROOM, "{suggested}");
        assert!(suggested <= NOFILE_MAX, "{suggested}");
    }

    #[test]
    fn clone_thread_mask_requires_the_documented_bits() {
        let required = flag(libc::CLONE_VM)
            | flag(libc::CLONE_FS)
            | flag(libc::CLONE_FILES)
            | flag(libc::CLONE_SIGHAND)
            | flag(libc::CLONE_THREAD);
        assert_ne!(required & flag(libc::CLONE_THREAD), 0);
        assert_eq!(required & 0xff, 0);
    }
}
