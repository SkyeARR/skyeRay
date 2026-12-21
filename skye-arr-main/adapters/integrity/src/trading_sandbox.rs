//! Landlock domain for the `skye` trading path.
//!
//! ABI: `landlock_abi::probe()` must be 6 or newer. The ruleset uses
//! `CompatLevel::HardRequirement`. Landlock is not a seccomp syscall filter
//! and it does not set resource limits. The model runner's syscall allowlist
//! and `RLIMIT_AS` / `RLIMIT_CPU` / `RLIMIT_NPROC` / `RLIMIT_NOFILE` caps live
//! in `bins/sandbox-exec`. That helper is not installed on the no-argument desk.
//! After `restrict_self` the process may:
//! - read files and directories under `read_dir`
//! - read, write, truncate, create, and unlink regular files under `journal_dir`
//! - read the resolver files needed for DNS
//! - connect TCP only to the ports in `connect_ports` (empty on dry-run, so
//!   connect is handled and not granted)
//!
//! TCP bind is handled and not granted. When the kernel ABI is at least 10,
//! UDP bind and connect are handled and not granted. Signal and abstract-unix
//! scopes are applied. The watchdog seccomp supervisor stays on `check` and
//! `watch` only. The no-argument desk boot is not this path and is not confined.
//!
//! A kernel that cannot enforce the ruleset returns an error. Callers must
//! not continue the trading path after that error.

use std::path::Path;

use crate::abi_registry::{EX_SANDBOX_MISCONFIGURED, EX_SANDBOX_TOO_OLD, EX_SANDBOX_UNAVAILABLE};
use crate::harden::{ConfinementRefusal, assert_only_thread};

/// Directories and connect ports for one trading process.
#[derive(Clone, Debug)]
pub struct TradingPaths<'a> {
    /// Read-only tree. Execute and mkdir are not granted.
    pub read_dir: &'a Path,
    /// Journal directory. Regular-file writes are granted here only.
    pub journal_dir: &'a Path,
    /// TCP ports the process may connect to. Empty denies every connect.
    pub connect_ports: &'a [u16],
}

/// Restrict the calling thread before trading work.
///
/// Non-Linux targets fail closed. This does not install the watchdog seccomp
/// supervisor; UDP is denied by the Landlock ruleset when the kernel has it.
pub fn confine_trading(paths: &TradingPaths<'_>) -> Result<(), ConfinementRefusal> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = paths;
        return Err(ConfinementRefusal {
            code: EX_SANDBOX_UNAVAILABLE,
            diagnostic: crate::abi_registry::ENOSYS_DIAGNOSTIC.to_owned(),
        });
    }
    #[cfg(target_os = "linux")]
    {
        confine_linux(paths)
    }
}

#[cfg(target_os = "linux")]
fn confine_linux(paths: &TradingPaths<'_>) -> Result<(), ConfinementRefusal> {
    let probed = landlock_abi::probe().ok();
    match confine_inner(paths) {
        Ok(()) => {
            if let Err(err) = write_landlock_record(paths.journal_dir, probed, true, false, ENFORCED_RIGHTS)
            {
                return Err(misconfigured(&format!(
                    "landlock-boot.json was not written: {err}"
                )));
            }
            Ok(())
        }
        Err(err) => {
            if let Err(write_err) = write_landlock_record(
                paths.journal_dir,
                probed,
                false,
                false,
                &err.diagnostic,
            ) {
                eprintln!(
                    "skye: failed to write landlock-boot.json in {}: {write_err}",
                    paths.journal_dir.display()
                );
            }
            Err(err)
        }
    }
}

/// Development record. Does not confine and does not trade.
///
/// `--dry-run`, `--live`, and `--confine-self-test` do not call this. They
/// stay fail-closed when the ruleset is not fully enforced.
pub fn record_best_effort(journal: &Path) -> Result<String, ConfinementRefusal> {
    let abi = landlock_abi::probe().ok();
    if let Err(err) = write_landlock_record(
        journal,
        abi,
        false,
        true,
        "development record only; trading commands do not honor best-effort",
    ) {
        return Err(misconfigured(&format!(
            "landlock-boot.json was not written: {err}"
        )));
    }
    Ok(format!("best-effort recorded abi {abi:?}; not trading"))
}

const ENFORCED_RIGHTS: &str = "handled: execute, write, read, read-dir, remove, make, refer, truncate, ioctl, and resolve-unix when ABI >= 9; granted: read on read_dir, read on resolver files, regular-file write/create/unlink on journal_dir only, TCP connect only to the configured ports; TCP bind handled and not granted; UDP bind and connect handled and not granted when ABI >= 10; signal and abstract-unix scopes applied. ABI v6 is Linux 6.12. Network rights are ABI v4. Ioctl rights are ABI v5. The trading path does not downgrade.";

fn write_landlock_record(
    journal: &Path,
    abi: Option<u32>,
    enforced: bool,
    best_effort: bool,
    detail: &str,
) -> Result<(), String> {
    let body = serde_json::json!({
        "abi": abi,
        "required_abi": 6,
        "best_effort": best_effort,
        "fully_enforced": enforced,
        "rights": detail,
    });
    std::fs::create_dir_all(journal).map_err(|err| err.to_string())?;
    let mut text = serde_json::to_string(&body).map_err(|err| err.to_string())?;
    text.push('\n');
    std::fs::write(journal.join("landlock-boot.json"), text).map_err(|err| {
        format!("{}: {err}", journal.join("landlock-boot.json").display())
    })
}

#[cfg(target_os = "linux")]
fn confine_inner(paths: &TradingPaths<'_>) -> Result<(), ConfinementRefusal> {
    if paths.connect_ports.len() > 8 || paths.connect_ports.contains(&0) {
        return Err(misconfigured(
            "landlock: trading connect list is empty-port or longer than 8",
        ));
    }
    let abi = match landlock_abi::probe() {
        Ok(abi) => abi,
        Err(landlock_abi::ProbeError::NotBuilt) => {
            return Err(ConfinementRefusal {
                code: EX_SANDBOX_UNAVAILABLE,
                diagnostic: crate::abi_registry::ENOSYS_DIAGNOSTIC.to_owned(),
            });
        }
        Err(landlock_abi::ProbeError::NotEnabled) => {
            return Err(ConfinementRefusal {
                code: EX_SANDBOX_TOO_OLD,
                diagnostic: "landlock: disabled; refusing to trade unprotected".into(),
            });
        }
        Err(landlock_abi::ProbeError::Other(code)) => {
            return Err(misconfigured(&format!(
                "landlock: probe errno {code}; refusing to trade unprotected"
            )));
        }
    };
    if abi < 6 {
        return Err(ConfinementRefusal {
            code: EX_SANDBOX_TOO_OLD,
            diagnostic: crate::abi_registry::TOO_OLD_DIAGNOSTIC.to_owned(),
        });
    }
    if let Err(err) = assert_only_thread() {
        return Err(misconfigured(&format!("{err:#}")));
    }
    let read_fd = open_resolved(paths.read_dir, true)?;
    let journal_fd = open_resolved(paths.journal_dir, true)?;

    use landlock::{
        AccessFs, AccessNet, CompatLevel, Compatible, NetPort, PathBeneath, Ruleset, RulesetAttr,
        RulesetCreatedAttr, RulesetStatus,
    };

    let mut fs = AccessFs::Execute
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
    if abi >= 9 {
        fs |= AccessFs::ResolveUnix;
    }
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(fs)
        .map_err(|err| misconfigured(&format!("landlock: handle filesystem access: {err}")))?
        .handle_access(AccessNet::BindTcp | AccessNet::ConnectTcp)
        .map_err(|err| misconfigured(&format!("landlock: handle TCP: {err}")))?;
    if abi >= 10 {
        ruleset = ruleset
            .handle_access(AccessNet::BindUdp | AccessNet::ConnectSendUdp)
            .map_err(|err| misconfigured(&format!("landlock: handle UDP: {err}")))?;
    }
    let mut created = ruleset
        .scope(landlock::Scope::Signal | landlock::Scope::AbstractUnixSocket)
        .map_err(|err| misconfigured(&format!("landlock: scope: {err}")))?
        .create()
        .map_err(|err| misconfigured(&format!("landlock: create ruleset: {err}")))?;

    created = created
        .add_rule(PathBeneath::new(
            read_fd,
            AccessFs::ReadFile | AccessFs::ReadDir,
        ))
        .map_err(|err| misconfigured(&format!("landlock: read rule: {err}")))?;
    created = created
        .add_rule(PathBeneath::new(
            journal_fd,
            AccessFs::ReadFile
                | AccessFs::ReadDir
                | AccessFs::WriteFile
                | AccessFs::Truncate
                | AccessFs::MakeReg
                | AccessFs::RemoveFile,
        ))
        .map_err(|err| misconfigured(&format!("landlock: journal rule: {err}")))?;
    for resolver in resolver_files() {
        created = created
            .add_rule(PathBeneath::new(resolver, AccessFs::ReadFile))
            .map_err(|err| misconfigured(&format!("landlock: resolver rule: {err}")))?;
    }
    for port in paths.connect_ports {
        created = created
            .add_rule(NetPort::new(*port, AccessNet::ConnectTcp))
            .map_err(|err| misconfigured(&format!("landlock: connect port {port}: {err}")))?;
    }

    let status = created
        .restrict_self()
        .map_err(|err| misconfigured(&format!("landlock: restrict_self: {err}")))?;
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err(misconfigured(
            "landlock: trading ruleset was not fully enforced; refusing to trade unprotected",
        ));
    }

    let canary = paths.read_dir.join(".skye_trading_canary");
    match std::fs::create_dir(&canary) {
        Err(err) if err.raw_os_error() == Some(libc::EACCES) => Ok(()),
        Ok(()) => {
            let _ = std::fs::remove_dir(&canary);
            Err(misconfigured(
                "landlock: trading mkdir canary was not denied; refusing to trade unprotected",
            ))
        }
        Err(err) => Err(misconfigured(&format!(
            "landlock: trading mkdir canary returned {err}; refusing to trade unprotected"
        ))),
    }
}

#[cfg(target_os = "linux")]
fn resolver_files() -> Vec<std::fs::File> {
    const CANDIDATES: &[&str] = &[
        "/etc/hosts",
        "/etc/nsswitch.conf",
        "/etc/gai.conf",
        "/etc/resolv.conf",
        "/mnt/wsl/resolv.conf",
        "/run/systemd/resolve/resolv.conf",
    ];
    let mut files = Vec::new();
    for candidate in CANDIDATES {
        let Ok(real) = std::fs::canonicalize(candidate) else {
            continue;
        };
        if let Ok(file) = open_resolved(&real, false) {
            files.push(file);
        }
    }
    files
}

#[cfg(target_os = "linux")]
fn open_resolved(path: &Path, directory: bool) -> Result<std::fs::File, ConfinementRefusal> {
    use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
    let mut flags = OFlags::RDONLY | OFlags::CLOEXEC;
    if directory {
        flags |= OFlags::DIRECTORY;
    }
    match openat2(CWD, path, flags, Mode::empty(), ResolveFlags::NO_SYMLINKS) {
        Ok(owned) => Ok(std::fs::File::from(owned)),
        Err(err) if err.raw_os_error() == libc::ELOOP => Err(misconfigured(&format!(
            "{} is a symlink; refusing landlock rule",
            path.display()
        ))),
        Err(err) => Err(misconfigured(&format!(
            "landlock openat2 {}: {err}",
            path.display()
        ))),
    }
}

fn misconfigured(diagnostic: &str) -> ConfinementRefusal {
    ConfinementRefusal {
        code: EX_SANDBOX_MISCONFIGURED,
        diagnostic: diagnostic.to_owned(),
    }
}
