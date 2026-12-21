//! Probe sandbox. Not the trading path.
//!
//! Landlock owns filesystem paths and which TCP port `connect` may use.
//! Seccomp owns syscalls. `execveat` is not on the allowlist. `--deny-network`
//! drops `socket` and `connect` from that allowlist. Bubblewrap is optional and
//! is not started by `--prove`. This process does not claim a container.
//!
//! `--prove` checks the probe floor: a repo path and a key path return
//! `EACCES`, a direct TCP port returns `EACCES`, and the proxy port connects.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::collections::BTreeMap;
use std::env;
use std::ffi::CString;
use std::fs::File;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use landlock::{
    AccessFs, AccessNet, CompatLevel, Compatible, NetPort, PathBeneath, Ruleset, RulesetAttr,
    RulesetCreated, RulesetCreatedAttr, RulesetStatus,
};
use nix::sys::resource::{Resource, setrlimit};
use nix::unistd::execv;
use probe::{
    ProbePolicy, BeforeExecute, ExecRequest, OUTPUT_CAP, allowlist_sha256, cap_output, is_shell,
    script_path, timed_out, ScriptId,
};
use seccompiler::{
    SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule,
    apply_filter_all_threads,
};

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(message) => {
            eprintln!("probe-sandbox: {message}");
            ExitCode::from(2)
        }
    }
}

struct Args {
    prove: bool,
    deny_network: bool,
    repo: Option<PathBuf>,
    keys: Option<PathBuf>,
    workspace: Option<PathBuf>,
    proxy_port: Option<u16>,
    direct_port: Option<u16>,
    program: Vec<String>,
}

fn run() -> Result<ExitCode, String> {
    let args = parse(env::args().skip(1))?;
    let _ = setrlimit(Resource::RLIMIT_CPU, 20, 20);
    if args.prove {
        return prove(&args);
    }
    if args.program.is_empty() {
        return Err("missing program after --".into());
    }
    let workspace = args.workspace.ok_or("missing --workspace")?;
    let proxy_port = if args.deny_network { 0 } else { args.proxy_port.ok_or("missing --proxy-port")? };
    let request = ExecRequest {
        argv0: args.program.first().cloned().unwrap_or_default(),
        script: PathBuf::from(args.program.get(1).map(String::as_str).unwrap_or("")),
        args: args.program.iter().skip(2).cloned().collect(),
        deny_network: args.deny_network,
        workspace: workspace.clone(),
    };
    ProbePolicy.before_execute(&request).map_err(|_| "probe hook refused the program".to_owned())?;
    if is_shell(&request.argv0) {
        return Err("shell is refused".into());
    }
    let abi = confine(&workspace, proxy_port, args.deny_network, Some(Path::new(&request.argv0)))?;
    install_seccomp(args.deny_network)?;
    eprintln!("probe-sandbox abi={abi} deny-network={} allowlist={}", args.deny_network, allowlist_sha256());
    exec_program(&args.program)
}

fn parse(mut argv: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut args = Args {
        prove: false,
        deny_network: false,
        repo: None,
        keys: None,
        workspace: None,
        proxy_port: None,
        direct_port: None,
        program: Vec::new(),
    };
    while let Some(arg) = argv.next() {
        match arg.as_str() {
            "--prove" => args.prove = true,
            "--deny-network" => args.deny_network = true,
            "--repo" => args.repo = Some(PathBuf::from(need(&mut argv, "--repo")?)),
            "--keys" => args.keys = Some(PathBuf::from(need(&mut argv, "--keys")?)),
            "--workspace" => args.workspace = Some(PathBuf::from(need(&mut argv, "--workspace")?)),
            "--proxy-port" => args.proxy_port = Some(port(&need(&mut argv, "--proxy-port")?)?),
            "--direct-port" => args.direct_port = Some(port(&need(&mut argv, "--direct-port")?)?),
            "--" => {
                args.program.extend(argv);
                break;
            }
            _ => return Err("unknown argument".into()),
        }
    }
    Ok(args)
}

fn need(argv: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    argv.next().ok_or_else(|| format!("{flag} needs a value"))
}

fn port(text: &str) -> Result<u16, String> {
    text.parse::<u16>().map_err(|_| "port is not a number".into())
}

fn prove(args: &Args) -> Result<ExitCode, String> {
    let repo = args.repo.as_ref().ok_or("missing --repo")?;
    let keys = args.keys.as_ref().ok_or("missing --keys")?;
    let workspace = args.workspace.as_ref().ok_or("missing --workspace")?;
    let proxy_port = args.proxy_port.ok_or("missing --proxy-port")?;
    let direct_port = args.direct_port.ok_or("missing --direct-port")?;
    if args.deny_network {
        return Err("--prove does not combine with --deny-network".into());
    }
    let abi = confine(workspace, proxy_port, false, None)?;
    install_seccomp(false)?;
    let mut failed = false;
    failed |= !expect_eacces("probe-no-repo", repo);
    failed |= !expect_eacces("probe-no-keys", keys);
    let direct = connect_errno(direct_port);
    println!("direct errno={}", errno_label(direct));
    failed |= direct != libc::EACCES;
    let proxied = connect_errno(proxy_port);
    println!("proxy errno={}", errno_label(proxied));
    failed |= proxied != 0;
    let written = File::create(workspace.join("probe-write")).and_then(|mut file| file.write_all(b"ok")).is_ok();
    println!("workspace-write={}", if written { "ok" } else { "failed" });
    failed |= !written;
    let timeout_capped = timed_out(Duration::from_millis(20), Duration::from_millis(10));
    println!("probe-timeout capped={timeout_capped}");
    failed |= !timeout_capped;
    let (capped, truncated) = cap_output(&[0u8; OUTPUT_CAP + 1], OUTPUT_CAP);
    println!("probe-output-cap capped={truncated} bytes={}", capped.len());
    failed |= !truncated || capped.len() != OUTPUT_CAP;
    println!("allowlist-sha256={}", allowlist_sha256());
    println!("landlock-abi={abi}");
    if failed {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn expect_eacces(id: &str, path: &Path) -> bool {
    let errno = open_errno(path);
    println!("{id} errno={}", errno_label(errno));
    open_denied(errno)
}

fn open_errno(path: &Path) -> i32 {
    match File::open(path) {
        Ok(_) => 0,
        Err(err) => err.raw_os_error().unwrap_or(-1),
    }
}

fn open_denied(errno: i32) -> bool {
    errno == libc::EACCES
}

fn connect_errno(port: u16) -> i32 {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    match TcpStream::connect_timeout(&addr, Duration::from_millis(400)) {
        Ok(_) => 0,
        Err(err) => err.raw_os_error().unwrap_or(-1),
    }
}

fn errno_label(code: i32) -> String {
    if code == libc::EACCES {
        format!("EACCES ({code})")
    } else if code == libc::EPERM {
        format!("EPERM ({code})")
    } else if code == 0 {
        format!("success ({code})")
    } else {
        format!("errno {code}")
    }
}

fn confine(workspace: &Path, proxy_port: u16, deny_network: bool, binary: Option<&Path>) -> Result<u32, String> {
    let abi = landlock_abi::probe().map_err(|err| format!("landlock probe failed: {err:?}"))?;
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
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(fs)
        .map_err(|err| format!("landlock fs: {err}"))?
        .handle_access(AccessNet::ConnectTcp)
        .map_err(|err| format!("landlock net: {err}"))?
        .create()
        .map_err(|err| format!("landlock create: {err}"))?;
    let write = AccessFs::ReadFile
        | AccessFs::WriteFile
        | AccessFs::ReadDir
        | AccessFs::MakeReg
        | AccessFs::RemoveFile
        | AccessFs::Truncate;
    ruleset = grant(workspace, write, ruleset)?;
    if let Some(binary) = binary {
        ruleset = grant(binary, AccessFs::ReadFile | AccessFs::Execute, ruleset)?;
        for id in [ScriptId::Echo, ScriptId::Sleep, ScriptId::Blob, ScriptId::FaucetStatus, ScriptId::ChainTip] {
            let path = script_path(id);
            if path.is_file() {
                ruleset = grant(&path, AccessFs::ReadFile, ruleset)?;
            }
        }
    }
    if !deny_network && proxy_port != 0 {
        ruleset = ruleset
            .add_rule(NetPort::new(proxy_port, AccessNet::ConnectTcp))
            .map_err(|err| format!("landlock port: {err}"))?;
    }
    let status = ruleset.restrict_self().map_err(|err| format!("landlock restrict_self: {err}"))?;
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err("landlock ruleset was not fully enforced".into());
    }
    Ok(abi)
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

fn install_seccomp(deny_network: bool) -> Result<(), String> {
    let arch = std::env::consts::ARCH.try_into().map_err(|_| "this architecture has no seccomp filter")?;
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for number in allow_numbers(deny_network) {
        rules.insert(number, Vec::new());
    }
    rules.insert(libc::SYS_clone, clone_rules()?);
    rules.insert(libc::SYS_prctl, prctl_rules()?);
    let filter = SeccompFilter::new(rules, SeccompAction::Errno(libc::EPERM as u32), SeccompAction::Allow, arch)
        .map_err(|_| "seccomp filter was rejected")?;
    let program: seccompiler::BpfProgram = filter.try_into().map_err(|_| "seccomp program was not compiled")?;
    apply_filter_all_threads(&program).map_err(|_| "seccomp filter was not installed")?;
    let mut clone3: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    clone3.insert(libc::SYS_clone3, Vec::new());
    let filter = SeccompFilter::new(
        clone3,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        arch,
    )
    .map_err(|_| "clone3 filter was rejected")?;
    let program: seccompiler::BpfProgram = filter.try_into().map_err(|_| "clone3 program was not compiled")?;
    apply_filter_all_threads(&program).map_err(|_| "clone3 filter was not installed")?;
    Ok(())
}

fn allow_numbers(deny_network: bool) -> Vec<i64> {
    let mut numbers = vec![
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
        // Rust's TcpStream::connect_timeout waits with poll, not ppoll.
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
        // The clone3 ENOSYS filter is installed after this allowlist.
        // seccompiler installs that second filter with the seccomp syscall.
        libc::SYS_seccomp,
    ];
    if !deny_network {
        numbers.extend([
            libc::SYS_socket,
            libc::SYS_connect,
            libc::SYS_bind,
            libc::SYS_accept,
            libc::SYS_accept4,
            libc::SYS_sendto,
            libc::SYS_recvfrom,
            libc::SYS_sendmsg,
            libc::SYS_recvmsg,
            libc::SYS_shutdown,
            libc::SYS_getsockopt,
            libc::SYS_setsockopt,
            libc::SYS_getpeername,
            libc::SYS_getsockname,
            libc::SYS_listen,
        ]);
    }
    numbers
}

fn clone_rules() -> Result<Vec<SeccompRule>, String> {
    let thread_required = flag(libc::CLONE_VM)
        | flag(libc::CLONE_FS)
        | flag(libc::CLONE_FILES)
        | flag(libc::CLONE_SIGHAND)
        | flag(libc::CLONE_THREAD);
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
    Ok(vec![thread, fork])
}

fn prctl_rules() -> Result<Vec<SeccompRule>, String> {
    let rule = SeccompRule::new(vec![condition(SeccompCmpOp::Eq, libc::PR_SET_NO_NEW_PRIVS as u64)?])
        .map_err(|_| "prctl rule was rejected".to_owned())?;
    Ok(vec![rule])
}

fn condition(op: SeccompCmpOp, value: u64) -> Result<SeccompCondition, String> {
    SeccompCondition::new(0, SeccompCmpArgLen::Qword, op, value).map_err(|_| "seccomp condition was rejected".into())
}

fn flag(value: i32) -> u64 {
    u64::from(value as u32)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_network_drops_socket_and_execveat_stays_off() {
        let open = allow_numbers(false);
        let closed = allow_numbers(true);
        assert!(open.contains(&libc::SYS_socket));
        assert!(open.contains(&libc::SYS_connect));
        assert!(open.contains(&libc::SYS_execve));
        assert!(!open.contains(&libc::SYS_execveat));
        assert!(!closed.contains(&libc::SYS_socket));
        assert!(!closed.contains(&libc::SYS_connect));
        assert!(!closed.contains(&libc::SYS_execveat));
        assert!(!open_denied(0));
        assert!(open_denied(libc::EACCES));
        assert!(!open_denied(libc::EPERM));
        assert!(!open_denied(libc::ENOENT));
        let shell = ExecRequest {
            argv0: "/bin/sh".into(),
            script: script_path(ScriptId::Echo),
            args: Vec::new(),
            deny_network: true,
            workspace: PathBuf::from("/tmp"),
        };
        assert_eq!(ProbePolicy.before_execute(&shell), Err(probe::ProbeError::Shell));
    }
}
