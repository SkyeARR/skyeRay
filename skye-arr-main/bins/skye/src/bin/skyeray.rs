//! Ops and dev tools. Does not trade, sign, or dial on its own.
//!
//! Watchdog words are handed to `codebase-watchdog`. Build words exec `cargo`
//! after setting the reproducibility environment the README names.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    let mut args = std::env::args().skip(1);
    let code = match args.next().as_deref() {
        Some("build") => cargo_build(),
        Some("check") => cargo_status(&["check", "--workspace", "--locked"]),
        Some("test") => cargo_status(&["test", "--workspace", "--locked"]),
        Some("doctest") => cargo_status(&["test", "--doc", "--workspace", "--locked"]),
        Some("lint") => cargo_status(&[
            "clippy",
            "--workspace",
            "--all-targets",
            "--locked",
            "--",
            "-D",
            "warnings",
        ]),
        Some("fmt") => cargo_status(&["fmt", "--check"]),
        Some("vet") => cargo_status(&["vet"]),
        Some("audit") => cargo_status(&["audit"]),
        Some("deny") => cargo_status(&["deny", "check"]),
        Some("sbom") => cargo_status(&["cyclonedx"]),
        Some("ci") => cargo_status(&["test", "--workspace", "--locked", "--offline"]),
        Some("repro") => repro(),
        Some("watchdog") => watchdog(&args.collect::<Vec<_>>()),
        Some("help") | Some("--help") | None => {
            println!("skyeray: build, check, test, doctest, lint, fmt, vet, audit, deny, sbom, repro, ci, watchdog");
            0
        }
        Some(other) => {
            eprintln!("[skyeray] unknown command {other}");
            2
        }
    };
    std::process::exit(code);
}

fn cargo_build() -> i32 {
    let mut cmd = Command::new("cargo");
    cmd.arg("build").arg("--workspace").arg("--locked");
    set_default(&mut cmd, "SOURCE_DATE_EPOCH", "1700000000");
    set_default(&mut cmd, "CARGO_INCREMENTAL", "0");
    let remap = format!(
        "-C debuginfo=0 --remap-path-prefix={}{}",
        std::env::current_dir().map(|dir| dir.display().to_string()).unwrap_or_else(|_| ".".to_owned()),
        "=skyeray"
    );
    set_default(&mut cmd, "RUSTFLAGS", &remap);
    status(cmd)
}

fn set_default(cmd: &mut Command, key: &str, value: &str) {
    match std::env::var(key) {
        Ok(current) if !current.is_empty() => {}
        _ => {
            cmd.env(key, value);
        }
    }
}

fn cargo_status(args: &[&str]) -> i32 {
    let mut cmd = Command::new("cargo");
    cmd.args(args);
    status(cmd)
}

fn status(mut cmd: Command) -> i32 {
    match cmd.status() {
        Ok(status) => status.code().unwrap_or(1),
        Err(err) => {
            eprintln!("[skyeray] {err}");
            2
        }
    }
}

fn repro() -> i32 {
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../scripts/repro-check.sh");
    let mut cmd = Command::new("sh");
    cmd.arg(script);
    status(cmd)
}

fn watchdog(args: &[String]) -> i32 {
    let Some(bin) = watchdog_bin() else {
        eprintln!("[skyeray] codebase-watchdog is not next to this binary");
        return 2;
    };
    let mut cmd = Command::new(bin);
    cmd.args(args);
    status(cmd)
}

fn watchdog_bin() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let path = exe.parent()?.join("codebase-watchdog");
    if path.is_file() {
        Some(path)
    } else {
        None
    }
}
