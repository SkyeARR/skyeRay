//! Ops and dev tools. Does not trade, sign, or dial on its own.
//!
//! Watchdog words are handed to `codebase-watchdog`. Build words exec `cargo`
//! after setting the reproducibility environment the README names.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(dispatch(&args));
}

fn dispatch(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        None | Some("help") | Some("--help") => {
            println!("{}", skye::command_guide());
            0
        }
        Some("watchdog") => watchdog(&args[1..]),
        Some(word) if args.len() == 1 => one_verb(word),
        _ => match skye::spoken(&args.join(" ")) {
            Some(skye::Spoken::Ops(verb)) => one_verb(verb),
            Some(skye::Spoken::Desk) => {
                eprintln!("[skyeray] does not trade");
                2
            }
            None => {
                eprintln!("[skyeray] unknown command {}", args.join(" "));
                2
            }
        },
    }
}

fn one_verb(word: &str) -> i32 {
    match word {
        "build" => cargo_build(),
        "check" => cargo_status(&["check", "--workspace", "--locked"]),
        "test" => cargo_status(&["test", "--workspace", "--locked"]),
        "doctest" => cargo_status(&["test", "--doc", "--workspace", "--locked"]),
        "lint" => cargo_status(&[
            "clippy",
            "--workspace",
            "--all-targets",
            "--locked",
            "--",
            "-D",
            "warnings",
        ]),
        "fmt" => cargo_status(&["fmt", "--check"]),
        "vet" => cargo_status(&["vet"]),
        "audit" => cargo_status(&["audit"]),
        "deny" => cargo_status(&["deny", "check"]),
        "sbom" => cargo_status(&["cyclonedx"]),
        "ci" => cargo_status(&["test", "--workspace", "--locked", "--offline"]),
        "repro" => repro(),
        "dashboard" => dashboard(),
        "watchdog" => watchdog(&[]),
        other => {
            eprintln!("[skyeray] unknown command {other}");
            2
        }
    }
}

fn cargo_build() -> i32 {
    let mut cmd = Command::new("cargo");
    cmd.arg("build").arg("--workspace").arg("--locked");
    set_default(&mut cmd, "SOURCE_DATE_EPOCH", "1700000000");
    set_default(&mut cmd, "CARGO_INCREMENTAL", "0");
    let remap = format!(
        "-C debuginfo=0 --remap-path-prefix={}{}",
        std::env::current_dir()
            .map(|dir| dir.display().to_string())
            .unwrap_or_else(|_| ".".to_owned()),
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

fn dashboard() -> i32 {
    let Some(bin) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("skye")))
        .filter(|path| path.is_file())
    else {
        eprintln!("[skyeray] skye is not next to this binary");
        return 2;
    };
    let mut cmd = Command::new(bin);
    cmd.arg("dashboard");
    status(cmd)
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
    if path.is_file() { Some(path) } else { None }
}
