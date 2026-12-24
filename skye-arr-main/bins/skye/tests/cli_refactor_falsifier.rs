//! Falsifiers for the three-binary desk split.
//!
//! These tests name the post-split argv. They are written against the tree
//! before that split. A missing binary or the old flag path is a failure.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn skye_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_skye"))
}

fn sibling(name: &str) -> PathBuf {
    skye_bin().parent().unwrap().join(name)
}

struct Ran {
    code: i32,
    text: String,
    still_running: bool,
}

fn run(bin: &Path, args: &[&str], dir: &Path, env: &[(&str, &str)], timeout: Duration) -> Result<Ran, String> {
    if !bin.is_file() {
        return Err(format!("missing {}", bin.display()));
    }
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .current_dir(dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("SKYE_BROADCAST", "0")
        .env_remove("SKYE_OWNER_SIG")
        .env_remove("SKYE_JOURNAL_CREDIT")
        .env_remove("SKYE_LIVE_CONFIRM");
    for (key, value) in env {
        cmd.env(key, value);
    }
    let mut child = cmd.spawn().map_err(|err| err.to_string())?;
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|err| err.to_string())? {
            break Some(status);
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(30));
    };
    let mut text = String::new();
    if let Some(mut out) = child.stdout.take() {
        let _ = out.read_to_string(&mut text);
    }
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_string(&mut text);
    }
    Ok(Ran {
        code: status.map(|status| status.code().unwrap_or(1)).unwrap_or(-1),
        text,
        still_running: status.is_none(),
    })
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("skye-cli-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn must_contain(ran: &Ran, needle: &str) -> Result<(), String> {
    if ran.text.contains(needle) {
        Ok(())
    } else {
        Err(format!("missing {needle:?} in code={} text={}", ran.code, ran.text))
    }
}

#[test]
fn skye_trade_can_broadcast_and_ray_trade_never_does() -> Result<(), String> {
    let dir = scratch("trade");
    let journal = dir.join("journal");
    fs::create_dir_all(&journal).unwrap();
    let sig = "aa".repeat(32);
    let live = [
        ("SKYE_OWNER_SIG", sig.as_str()),
        ("SKYE_JOURNAL_CREDIT", "1"),
        ("SKYE_NOTIONAL_ATOMIC", "1"),
        ("SKYE_JOURNAL_DIR", journal.to_str().unwrap()),
        ("SKYE_LIVE_CONFIRM", "yes"),
        ("SKYE_BROADCAST", "1"),
    ];
    let skye = run(&skye_bin(), &["trade"], &dir, &live, Duration::from_secs(3))?;
    if skye.code != 0 || !skye.text.contains("sent_attempts=1") {
        return Err(format!("skye trade did not broadcast: code={} {}", skye.code, skye.text));
    }
    let ray = run(&sibling("ray"), &["trade"], &dir, &live, Duration::from_secs(3))?;
    if ray.code != 0 || !ray.text.contains("broadcast=0") || !ray.text.contains("signed=0") {
        return Err(format!("ray trade was not paper: code={} {}", ray.code, ray.text));
    }
    if ray.text.contains("sent_attempts=1") || ray.text.contains("broadcast ") {
        return Err(format!("ray trade signed or broadcast: {}", ray.text));
    }
    Ok(())
}

#[test]
fn skye_run_live_requires_owner_sig_and_journal_credit() -> Result<(), String> {
    let dir = scratch("owner");
    let journal = dir.join("journal");
    fs::create_dir_all(&journal).unwrap();
    let journal_s = journal.to_str().unwrap();
    let missing = run(
        &skye_bin(),
        &["run", "--live"],
        &dir,
        &[("SKYE_JOURNAL_DIR", journal_s), ("SKYE_LIVE_CONFIRM", "yes")],
        Duration::from_secs(3),
    )?;
    if missing.code == 0 || !missing.text.contains("SKYE_OWNER_SIG") {
        return Err(format!("missing sig was accepted: code={} {}", missing.code, missing.text));
    }
    let short = run(
        &skye_bin(),
        &["run", "--live"],
        &dir,
        &[
            ("SKYE_OWNER_SIG", "abcd"),
            ("SKYE_JOURNAL_DIR", journal_s),
            ("SKYE_LIVE_CONFIRM", "yes"),
        ],
        Duration::from_secs(3),
    )?;
    if short.code == 0 || !short.text.contains("at least 32 bytes") {
        return Err(format!("short sig was accepted: {}", short.text));
    }
    let credit = run(
        &skye_bin(),
        &["run", "--live"],
        &dir,
        &[
            ("SKYE_OWNER_SIG", &"11".repeat(32)),
            ("SKYE_JOURNAL_CREDIT", "0"),
            ("SKYE_NOTIONAL_ATOMIC", "5"),
            ("SKYE_JOURNAL_DIR", journal_s),
            ("SKYE_LIVE_CONFIRM", "yes"),
        ],
        Duration::from_secs(3),
    )?;
    if credit.code == 0 || !credit.text.contains("journal credit") {
        return Err(format!("short credit was accepted: {}", credit.text));
    }
    Ok(())
}

#[test]
fn skye_run_live_writes_landlock_boot_json() -> Result<(), String> {
    let dir = scratch("landlock");
    let journal = dir.join("journal");
    fs::create_dir_all(&journal).unwrap();
    let _ = run(
        &skye_bin(),
        &["run", "--live"],
        &dir,
        &[
            ("SKYE_OWNER_SIG", &"22".repeat(32)),
            ("SKYE_JOURNAL_CREDIT", "1"),
            ("SKYE_NOTIONAL_ATOMIC", "1"),
            ("SKYE_JOURNAL_DIR", journal.to_str().unwrap()),
            ("SKYE_LIVE_CONFIRM", "yes"),
        ],
        Duration::from_secs(3),
    )?;
    let record = journal.join("landlock-boot.json");
    if !record.is_file() {
        return Err(format!("landlock-boot.json missing at {}", record.display()));
    }
    Ok(())
}

#[test]
fn readonly_quotes_do_not_dial() -> Result<(), String> {
    let dir = scratch("quote");
    for bin in [skye_bin(), sibling("ray")] {
        for args in [vec!["usdc-quote"], vec!["ata-balance"]] {
            let ran = run(&bin, &args, &dir, &[], Duration::from_secs(3))?;
            if ran.code != 0 || ran.text.contains("dial=1") || ran.text.contains("eth_send") {
                return Err(format!("{:?} {:?} dialed: code={} {}", bin, args, ran.code, ran.text));
            }
        }
    }
    Ok(())
}

#[test]
fn bare_skye_loops_and_bare_ray_is_paper() -> Result<(), String> {
    let dir = scratch("bare");
    let skye = run(&skye_bin(), &[], &dir, &[("SKYE_BROADCAST", "0")], Duration::from_millis(700))?;
    if !skye.still_running && skye.code != 0 {
        return Err(format!("bare skye exited: code={} {}", skye.code, skye.text));
    }
    let ray = run(&sibling("ray"), &[], &dir, &[("SKYE_BROADCAST", "0")], Duration::from_millis(700))?;
    if !ray.still_running && !ray.text.contains("strategy=paper") {
        return Err(format!("bare ray was not the paper loop: code={} {}", ray.code, ray.text));
    }
    if ray.text.contains("sent_attempts=1") {
        return Err(format!("bare ray broadcast: {}", ray.text));
    }
    Ok(())
}

#[test]
fn old_flags_do_not_keep_silent_behaviour() -> Result<(), String> {
    let dir = scratch("flags");
    let flags = [
        ("--run", "skye run"),
        ("--live", "skye run --live"),
        ("--dry-run", "skye run --dry-run"),
        ("--usdc-quote", "skye usdc-quote"),
        ("--ata-balance", "skye ata-balance"),
        ("--session", "skye run --session"),
        ("--arb-probe", "skye run --arb-probe"),
        ("--arb-live", "skye run --arb-live"),
        ("--probe", "skye run --probe"),
        ("--best-effort", "skye run --best-effort"),
        ("--confine-self-test", "skye run --confine-self-test"),
    ];
    for (flag, form) in flags {
        let ran = run(&skye_bin(), &[flag], &dir, &[], Duration::from_secs(2))?;
        let named = ran.text.contains(form);
        let bridged = named && ran.text.contains("migration");
        let hard = ran.code != 0 && named;
        if !bridged && !hard {
            return Err(format!("{flag} kept silent behaviour: code={} {}", ran.code, ran.text));
        }
    }
    Ok(())
}

#[test]
fn skye_run_help_differs_from_ray_run_help() -> Result<(), String> {
    let dir = scratch("help");
    let skye = run(&skye_bin(), &["run", "--help"], &dir, &[], Duration::from_secs(2))?;
    let ray = run(&sibling("ray"), &["run", "--help"], &dir, &[], Duration::from_secs(2))?;
    if skye.code != 0 || ray.code != 0 || skye.text == ray.text {
        return Err(format!("helps are not two trees: skye={} ray={}", skye.text, ray.text));
    }
    if !skye.text.contains("live") || !ray.text.contains("paper") {
        return Err(format!("help text does not name the desk: {} | {}", skye.text, ray.text));
    }
    Ok(())
}

#[test]
fn one_run_loop_two_strategies() -> Result<(), String> {
    let dir = scratch("loop");
    let skye = run(&skye_bin(), &["run", "--dry-run"], &dir, &[], Duration::from_secs(3))?;
    let ray = run(&sibling("ray"), &["run", "--dry-run"], &dir, &[], Duration::from_secs(3))?;
    if !skye.text.contains("loop=run_loop") || !skye.text.contains("strategy=live") {
        return Err(format!("skye run is not the shared loop: {}", skye.text));
    }
    if !ray.text.contains("loop=run_loop") || !ray.text.contains("strategy=paper") {
        return Err(format!("ray run is not the shared loop: {}", ray.text));
    }
    if skye.text.contains("strategy=paper") || ray.text.contains("strategy=live") {
        return Err("strategies are aliases".into());
    }
    Ok(())
}

#[test]
fn skyeray_watchdog_reaches_the_handlers() -> Result<(), String> {
    let dir = scratch("wd-help");
    let ran = run(
        &sibling("skyeray"),
        &["watchdog", "keygen", "--help"],
        &dir,
        &[],
        Duration::from_secs(2),
    )?;
    if ran.code != 0 || !ran.text.contains("out-dir") && !ran.text.contains("out_dir") {
        return Err(format!("skyeray watchdog keygen help: code={} {}", ran.code, ran.text));
    }
    Ok(())
}

#[test]
fn moved_run_flags_keep_their_mode() -> Result<(), String> {
    let dir = scratch("mode");
    let dry = run(&skye_bin(), &["run", "--dry-run"], &dir, &[], Duration::from_secs(3))?;
    if !dry.text.contains("mode=DryRun") && !dry.text.contains("RunMode::DryRun") {
        return Err(format!("dry-run mode missing: {}", dry.text));
    }
    let live = run(
        &skye_bin(),
        &["run", "--live"],
        &dir,
        &[("SKYE_OWNER_SIG", &"33".repeat(32)), ("SKYE_JOURNAL_CREDIT", "1"), ("SKYE_LIVE_CONFIRM", "yes")],
        Duration::from_secs(3),
    )?;
    if !live.text.contains("mode=Live") && !live.text.contains("RunMode::Live") {
        return Err(format!("live mode missing: {}", live.text));
    }
    Ok(())
}

fn fake_cargo(dir: &Path, code: i32) -> PathBuf {
    let bin_dir = dir.join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let cargo = bin_dir.join("cargo");
    fs::write(
        &cargo,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$0\" \"$@\" > \"{}/argv\"\nenv > \"{}/env\"\nexit {code}\n",
            dir.display(),
            dir.display()
        ),
    )
    .unwrap();
    let _ = Command::new("chmod").arg("+x").arg(&cargo).status();
    bin_dir
}

#[test]
fn skyeray_build_sets_repro_env_unless_the_caller_did() -> Result<(), String> {
    let dir = scratch("build-env");
    let path = fake_cargo(&dir, 0);
    let bin = sibling("skyeray");
    let ran = run(
        &bin,
        &["build"],
        &dir,
        &[("PATH", &format!("{}:{}", path.display(), std::env::var("PATH").unwrap_or_default()))],
        Duration::from_secs(3),
    )?;
    if ran.code != 0 {
        return Err(format!("build exit {} {}", ran.code, ran.text));
    }
    let env = fs::read_to_string(dir.join("env")).map_err(|err| err.to_string())?;
    for needle in [
        "SOURCE_DATE_EPOCH=1700000000",
        "CARGO_INCREMENTAL=0",
        "debuginfo=0",
        "--remap-path-prefix=",
        "=skyeray",
    ] {
        if !env.contains(needle) {
            return Err(format!("build env missing {needle}: {env}"));
        }
    }
    let caller = scratch("build-caller");
    let path = fake_cargo(&caller, 0);
    let _ = run(
        &bin,
        &["build"],
        &caller,
        &[
            ("PATH", &format!("{}:{}", path.display(), std::env::var("PATH").unwrap_or_default())),
            ("SOURCE_DATE_EPOCH", "9"),
            ("CARGO_INCREMENTAL", "1"),
            ("RUSTFLAGS", "-C debuginfo=2"),
        ],
        Duration::from_secs(3),
    )?;
    let env = fs::read_to_string(caller.join("env")).map_err(|err| err.to_string())?;
    if !env.contains("SOURCE_DATE_EPOCH=9") || !env.contains("CARGO_INCREMENTAL=1") || !env.contains("debuginfo=2") {
        return Err(format!("caller env was overwritten: {env}"));
    }
    Ok(())
}

#[test]
fn skyeray_build_returns_cargo_status() -> Result<(), String> {
    let dir = scratch("build-exit");
    let path = fake_cargo(&dir, 7);
    let ran = run(
        &sibling("skyeray"),
        &["build"],
        &dir,
        &[("PATH", &format!("{}:{}", path.display(), std::env::var("PATH").unwrap_or_default()))],
        Duration::from_secs(3),
    )?;
    if ran.code != 7 {
        return Err(format!("wanted cargo status 7, got {} {}", ran.code, ran.text));
    }
    Ok(())
}

fn argv_has(dir: &Path, parts: &[&str]) -> Result<(), String> {
    let argv = fs::read_to_string(dir.join("argv")).map_err(|err| err.to_string())?;
    for part in parts {
        if !argv.contains(part) {
            return Err(format!("argv missing {part}: {argv}"));
        }
    }
    Ok(())
}

#[test]
fn skyeray_lint_is_clippy_deny_warnings() -> Result<(), String> {
    let dir = scratch("lint");
    let path = fake_cargo(&dir, 0);
    let ran = run(
        &sibling("skyeray"),
        &["lint"],
        &dir,
        &[("PATH", &format!("{}:{}", path.display(), std::env::var("PATH").unwrap_or_default()))],
        Duration::from_secs(3),
    )?;
    if ran.code != 0 {
        return Err(format!("lint {}", ran.text));
    }
    argv_has(&dir, &["clippy", "--workspace", "--all-targets", "--locked", "-D", "warnings"])
}

#[test]
fn skyeray_fmt_checks_and_does_not_rewrite() -> Result<(), String> {
    let dir = scratch("fmt");
    let dirty = dir.join("dirty.rs");
    let body = "fn main(){println!(\"x\");}\n";
    fs::write(&dirty, body).unwrap();
    let path = fake_cargo(&dir, 3);
    let ran = run(
        &sibling("skyeray"),
        &["fmt"],
        &dir,
        &[("PATH", &format!("{}:{}", path.display(), std::env::var("PATH").unwrap_or_default()))],
        Duration::from_secs(3),
    )?;
    if ran.code == 0 {
        return Err("fmt --check failure was swallowed".into());
    }
    argv_has(&dir, &["fmt", "--check"])?;
    let after = fs::read_to_string(&dirty).map_err(|err| err.to_string())?;
    if after != body {
        return Err(format!("fmt rewrote the file: {after}"));
    }
    Ok(())
}

#[test]
fn skyeray_check_test_doctest_are_locked() -> Result<(), String> {
    let bin = sibling("skyeray");
    for cmd in ["check", "test", "doctest"] {
        let dir = scratch(cmd);
        let path = fake_cargo(&dir, 0);
        let ran = run(
            &bin,
            &[cmd],
            &dir,
            &[("PATH", &format!("{}:{}", path.display(), std::env::var("PATH").unwrap_or_default()))],
            Duration::from_secs(3),
        )?;
        if ran.code != 0 {
            return Err(format!("{cmd} {}", ran.text));
        }
        argv_has(&dir, &["--locked"])?;
    }
    Ok(())
}

#[test]
fn skyeray_watchdog_keygen_writes_default_key() -> Result<(), String> {
    let dir = scratch("keygen");
    let out = dir.join("keys");
    fs::create_dir_all(&out).unwrap();
    let ran = run(
        &sibling("skyeray"),
        &["watchdog", "keygen", "--out-dir", out.to_str().unwrap()],
        &dir,
        &[],
        Duration::from_secs(5),
    )?;
    if ran.code != 0 || !out.join("default.key").is_file() || !out.join("default.pub").is_file() {
        return Err(format!("keygen code={} {}", ran.code, ran.text));
    }
    Ok(())
}

#[test]
fn skyeray_watchdog_check_rejects_tamper() -> Result<(), String> {
    let dir = scratch("check");
    let ran = run(
        &sibling("skyeray"),
        &["watchdog", "check", dir.to_str().unwrap(), "--public-key", dir.join("missing.pub").to_str().unwrap()],
        &dir,
        &[],
        Duration::from_secs(3),
    )?;
    if ran.code == 0 {
        return Err(format!("tamper or missing baseline exited 0: {}", ran.text));
    }
    Ok(())
}

#[test]
fn skyeray_watchdog_watch_sees_tamper_inside_five_seconds() -> Result<(), String> {
    let dir = scratch("watch");
    let tree = dir.join("tree");
    fs::create_dir_all(&tree).unwrap();
    fs::write(tree.join("file"), b"one").unwrap();
    let bin = sibling("skyeray");
    if !bin.is_file() {
        return Err(format!("missing {}", bin.display()));
    }
    let mut child = Command::new(&bin)
        .args(["watchdog", "watch", tree.to_str().unwrap(), "--interval", "1", "--public-key", dir.join("missing.pub").to_str().unwrap()])
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| err.to_string())?;
    thread::sleep(Duration::from_secs(2));
    fs::write(tree.join("file"), b"two").unwrap();
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|err| err.to_string())? {
            break status;
        }
        if start.elapsed() > Duration::from_secs(5) {
            let _ = child.kill();
            return Err("watch did not exit within 5s of the tamper".into());
        }
        thread::sleep(Duration::from_millis(50));
    };
    if status.success() {
        return Err("watch exited 0 after tamper".into());
    }
    Ok(())
}

#[test]
fn skyeray_subcommands_do_not_open_a_socket() -> Result<(), String> {
    let strace = ["/usr/bin/strace", "/usr/local/bin/strace"]
        .into_iter()
        .map(std::path::PathBuf::from)
        .find(|path| path.is_file())
        .ok_or_else(|| "strace is not installed".to_owned())?;
    let dir = scratch("net");
    let path = fake_cargo(&dir, 0);
    let bin = sibling("skyeray");
    if !bin.is_file() {
        return Err(format!("missing {}", bin.display()));
    }
    for cmd in ["build", "check", "lint", "fmt", "test", "doctest", "watchdog"] {
        let trace = dir.join(format!("{cmd}.strace"));
        let mut child = Command::new(&strace);
        child
            .args(["-f", "-e", "trace=network", "-o"])
            .arg(&trace)
            .arg(&bin)
            .arg(cmd)
            .current_dir(&dir)
            .env("PATH", format!("{}:{}", path.display(), std::env::var("PATH").unwrap_or_default()))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let ran = child.status().map_err(|err| err.to_string())?;
        let _ = ran;
        let body = fs::read_to_string(&trace).unwrap_or_default();
        if body.contains("connect(") || body.contains("socket(") {
            return Err(format!("{cmd} dialed:\n{body}"));
        }
    }
    Ok(())
}

#[test]
fn ray_english_trade_and_hold_stay_paper() -> Result<(), String> {
    let dir = scratch("ray-en");
    let ray = sibling("ray");
    for args in [
        &["ray", "trade"][..],
        &["do", "not", "send"][..],
        &["SKYE", "BUY"][..],
    ] {
        let ran = run(&ray, &args, &dir, &[], Duration::from_secs(3))?;
        if ran.code != 0 || ran.still_running {
            return Err(format!(
                "ray {} code={} running={} {}",
                args.join(" "),
                ran.code,
                ran.still_running,
                ran.text
            ));
        }
        for needle in ["strategy=paper", "broadcast=0", "signed=0"] {
            must_contain(&ran, needle)?;
        }
        if ran.text.contains("sent_attempts") {
            return Err(format!("ray english signed or sent: {}", ran.text));
        }
    }
    Ok(())
}

#[test]
fn ray_english_go_live_does_not_broadcast() -> Result<(), String> {
    let dir = scratch("ray-live");
    let ran = run(&sibling("ray"), &["go", "live"], &dir, &[], Duration::from_secs(3))?;
    if ran.code != 2 {
        return Err(format!("go live code={} {}", ran.code, ran.text));
    }
    must_contain(&ran, "does not broadcast")?;
    if ran.text.contains("sent_attempts") {
        return Err(format!("go live broadcast: {}", ran.text));
    }
    Ok(())
}

#[test]
fn skyeray_english_check_the_format_is_fmt_check() -> Result<(), String> {
    let dir = scratch("en-fmt");
    let path = fake_cargo(&dir, 0);
    let ran = run(
        &sibling("skyeray"),
        &["check", "the", "format"],
        &dir,
        &[(
            "PATH",
            &format!("{}:{}", path.display(), std::env::var("PATH").unwrap_or_default()),
        )],
        Duration::from_secs(3),
    )?;
    if ran.code != 0 {
        return Err(format!("check the format {}", ran.text));
    }
    argv_has(&dir, &["fmt", "--check"])
}

#[test]
fn skyeray_english_watch_the_code_reaches_watchdog() -> Result<(), String> {
    let dir = scratch("en-watch");
    let ran = run(
        &sibling("skyeray"),
        &["watch", "the", "code"],
        &dir,
        &[],
        Duration::from_secs(3),
    )?;
    if ran.text.contains("unknown command") {
        return Err(format!("watch the code was not a sentence: {}", ran.text));
    }
    must_contain(&ran, "keygen")
}

#[test]
fn skyeray_english_go_live_does_not_trade() -> Result<(), String> {
    let dir = scratch("en-trade");
    let ran = run(
        &sibling("skyeray"),
        &["go", "live"],
        &dir,
        &[],
        Duration::from_secs(3),
    )?;
    if ran.code != 2 {
        return Err(format!("skyeray go live code={} {}", ran.code, ran.text));
    }
    must_contain(&ran, "does not trade")?;
    if ran.text.contains("sent_attempts") {
        return Err(format!("skyeray traded: {}", ran.text));
    }
    Ok(())
}

#[test]
fn lowercase_help_names_each_command() -> Result<(), String> {
    let dir = scratch("help");
    let skye = run(&skye_bin(), &["help"], &dir, &[], Duration::from_secs(2))?;
    let ray = run(&sibling("ray"), &["help"], &dir, &[], Duration::from_secs(2))?;
    let ops = run(&sibling("skyeray"), &["help"], &dir, &[], Duration::from_secs(2))?;
    for ran in [&skye, &ray, &ops] {
        if ran.code != 0 {
            return Err(format!("help code={} {}", ran.code, ran.text));
        }
        if ran.text.contains("SKYE ") || ran.text.contains("RAY ") {
            return Err(format!("help is not lowercase:\n{}", ran.text));
        }
    }
    for needle in [
        "skye buy — set the plan side to buy, then run the live plan",
        "skye sell — set the plan side to sell, then run the live plan",
        "ray buy — paper loop, side is not sent, broadcast=0, signed=0",
        "skyeray watchdog keygen — write default.key and default.pub; run it again to rotate",
        "skye usdc-quote — print the local 1000 usdc quote, dial=0",
    ] {
        if !skye.text.contains(needle) && !ray.text.contains(needle) && !ops.text.contains(needle) {
            return Err(format!("missing {needle:?}\nskye={}\nray={}\nops={}", skye.text, ray.text, ops.text));
        }
    }
    Ok(())
}

#[test]
fn lowercase_ray_buy_sell_hold_stay_paper() -> Result<(), String> {
    let dir = scratch("ray-lower");
    let ray = sibling("ray");
    for args in [&["buy"][..], &["sell"][..], &["hold"][..]] {
        let ran = run(&ray, args, &dir, &[], Duration::from_secs(3))?;
        if ran.code != 0 || ran.still_running {
            return Err(format!("{:?} code={} running={} {}", args, ran.code, ran.still_running, ran.text));
        }
        if ran.text.contains("unknown command") || ran.text.contains("sent_attempts") {
            return Err(format!("{:?} {}", args, ran.text));
        }
        for needle in ["strategy=paper", "broadcast=0", "signed=0"] {
            must_contain(&ran, needle)?;
        }
    }
    Ok(())
}

#[test]
fn old_codebase_watchdog_still_runs_or_names_skyeray() -> Result<(), String> {
    let dir = scratch("old-name");
    let old = sibling("codebase-watchdog");
    let ran = run(&old, &["--help"], &dir, &[], Duration::from_secs(2))?;
    if ran.code == 0 {
        return Ok(());
    }
    if ran.text.contains("skyeray watchdog") {
        return Ok(());
    }
    Err(format!("old name neither works nor migrates: code={} {}", ran.code, ran.text))
}
