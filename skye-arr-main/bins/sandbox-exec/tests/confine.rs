//! The helper denies `socket` and can still exec `/usr/bin/echo`.

// Unit tests unwrap on purpose. Without cfg(test) the library target still denies unwrap, expect, and panic.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
use std::process::Command;

#[test]
fn prove_denies_socket_and_echo_still_runs() {
    let bin = env!("CARGO_BIN_EXE_sandbox-exec");
    let prove = match Command::new(bin).arg("--prove").output() {
        Ok(output) => output,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(101);
        }
    };
    if !prove.status.success() {
        eprintln!(
            "prove failed: {}",
            String::from_utf8_lossy(&prove.stderr)
        );
        std::process::exit(101);
    }
    let stdout = String::from_utf8_lossy(&prove.stdout);
    assert!(stdout.contains("seccomp-ok"), "{stdout}");

    let echo = match Command::new(bin)
        .args(["--as", "134217728", "--cpu", "5", "--nproc", "256", "--nofile", "32", "--"])
        .arg("/usr/bin/echo")
        .arg("model-ok")
        .output()
    {
        Ok(output) => output,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(101);
        }
    };
    if !echo.status.success() {
        eprintln!("echo failed: {}", String::from_utf8_lossy(&echo.stderr));
        std::process::exit(101);
    }
    let text = String::from_utf8_lossy(&echo.stdout);
    assert!(text.contains("model-ok"), "{text}");
}
