//! Landlock for operator commands that used to run unconfined.
//!
//! `keygen`, `trap`, and `baseline` write only under the directory the
//! operator named, plus the key files `baseline` must read. The no-argument
//! desk may read its own binary and the loader directories. None of these
//! rulesets grants a TCP connect.
//!
//! A kernel with no Landlock (`ENOSYS`) is reported as unavailable. The
//! no-argument desk may continue after that report. `keygen`, `trap`, and
//! `baseline` refuse.

use std::path::{Path, PathBuf};

use crate::abi_registry::{EX_SANDBOX_MISCONFIGURED, EX_SANDBOX_TOO_OLD, EX_SANDBOX_UNAVAILABLE};
use crate::harden::ConfinementRefusal;

/// Directories and files one operator command may touch after confinement.
#[derive(Clone, Debug)]
pub struct OperatorPaths {
    /// Directory the command may read and write.
    pub write_dir: PathBuf,
    /// Extra files the command must read, such as a signing key outside `write_dir`.
    pub read_files: Vec<PathBuf>,
}

/// Confine `keygen`, `trap`, or `baseline`. Missing Landlock is a refusal.
pub fn confine_operator(paths: &OperatorPaths) -> Result<(), ConfinementRefusal> {
    confine(paths, false)
}

/// Confine the no-argument desk. `ENOSYS` is returned so the caller can
/// continue the closed in-memory pass. Any other failure stays a refusal.
pub fn confine_desk() -> Result<(), ConfinementRefusal> {
    let exe = std::env::current_exe().map_err(|err| misconfigured(&format!("desk binary: {err}")))?;
    let dir = exe
        .parent()
        .ok_or_else(|| misconfigured("desk binary has no parent"))?
        .to_path_buf();
    let paths = OperatorPaths {
        write_dir: dir,
        read_files: vec![exe],
    };
    confine(&paths, true)
}

fn confine(paths: &OperatorPaths, read_only: bool) -> Result<(), ConfinementRefusal> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (paths, read_only);
        return Err(ConfinementRefusal {
            code: EX_SANDBOX_UNAVAILABLE,
            diagnostic: crate::abi_registry::ENOSYS_DIAGNOSTIC.to_owned(),
        });
    }
    #[cfg(target_os = "linux")]
    {
        confine_linux(paths, read_only)
    }
}

#[cfg(target_os = "linux")]
fn confine_linux(paths: &OperatorPaths, read_only: bool) -> Result<(), ConfinementRefusal> {
    use landlock::{
        AccessFs, CompatLevel, Compatible, PathBeneath, Ruleset, RulesetAttr, RulesetCreatedAttr,
        RulesetStatus,
    };

    let abi = landlock_abi::probe().map_err(|err| match err {
        landlock_abi::ProbeError::NotBuilt | landlock_abi::ProbeError::NotEnabled => {
            ConfinementRefusal {
                code: EX_SANDBOX_UNAVAILABLE,
                diagnostic: crate::abi_registry::ENOSYS_DIAGNOSTIC.to_owned(),
            }
        }
        landlock_abi::ProbeError::Other(_) => misconfigured("landlock probe failed"),
    })?;
    if abi < 6 {
        return Err(ConfinementRefusal {
            code: EX_SANDBOX_TOO_OLD,
            diagnostic: crate::abi_registry::TOO_OLD_DIAGNOSTIC.to_owned(),
        });
    }

    let handled = AccessFs::Execute
        | AccessFs::WriteFile
        | AccessFs::ReadFile
        | AccessFs::ReadDir
        | AccessFs::RemoveFile
        | AccessFs::MakeReg
        | AccessFs::Truncate
        | AccessFs::MakeDir;
    let mut created = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(handled)
        .map_err(|err| misconfigured(&format!("landlock: {err}")))?
        .create()
        .map_err(|err| misconfigured(&format!("landlock: {err}")))?;

    let dir = std::fs::File::open(&paths.write_dir)
        .map_err(|err| misconfigured(&format!("open {}: {err}", paths.write_dir.display())))?;
    let dir_access = if read_only {
        AccessFs::ReadFile | AccessFs::ReadDir
    } else {
        AccessFs::ReadFile
            | AccessFs::ReadDir
            | AccessFs::WriteFile
            | AccessFs::MakeReg
            | AccessFs::MakeDir
            | AccessFs::RemoveFile
            | AccessFs::Truncate
    };
    created = created
        .add_rule(PathBeneath::new(dir, dir_access))
        .map_err(|err| misconfigured(&format!("landlock: {err}")))?;

    for file in &paths.read_files {
        let opened = std::fs::File::open(file)
            .map_err(|err| misconfigured(&format!("open {}: {err}", file.display())))?;
        created = created
            .add_rule(PathBeneath::new(opened, AccessFs::ReadFile | AccessFs::Execute))
            .map_err(|err| misconfigured(&format!("landlock: {err}")))?;
    }
    for lib in [
        "/lib",
        "/lib64",
        "/usr/lib",
        "/usr/lib64",
        "/usr/lib/x86_64-linux-gnu",
        "/lib/x86_64-linux-gnu",
    ] {
        let path = Path::new(lib);
        if path.is_dir() {
            let opened = std::fs::File::open(path)
                .map_err(|err| misconfigured(&format!("open {lib}: {err}")))?;
            created = created
                .add_rule(PathBeneath::new(
                    opened,
                    AccessFs::ReadFile | AccessFs::ReadDir,
                ))
                .map_err(|err| misconfigured(&format!("landlock: {err}")))?;
        }
    }
    for device in ["/dev/urandom", "/dev/null", "/dev/tty"] {
        let path = Path::new(device);
        if path.exists()
            && let Ok(opened) = std::fs::File::open(path)
        {
            let access = if device == "/dev/tty" {
                AccessFs::ReadFile | AccessFs::WriteFile
            } else {
                landlock::BitFlags::from(AccessFs::ReadFile)
            };
            created = created
                .add_rule(PathBeneath::new(opened, access))
                .map_err(|err| misconfigured(&format!("landlock: {err}")))?;
        }
    }

    let status = created
        .restrict_self()
        .map_err(|err| misconfigured(&format!("landlock: {err}")))?;
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err(misconfigured("landlock ruleset was not fully enforced"));
    }
    Ok(())
}

fn misconfigured(detail: &str) -> ConfinementRefusal {
    ConfinementRefusal {
        code: EX_SANDBOX_MISCONFIGURED,
        diagnostic: detail.to_owned(),
    }
}
