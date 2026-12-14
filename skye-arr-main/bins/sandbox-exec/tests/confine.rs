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
            panic!("test failed");
        }
    };
    if !prove.status.success() {
        let err = String::from_utf8_lossy(&prove.stderr);
        assert!(
            err.contains("landlock"),
            "prove failed without a landlock refusal: {err}"
        );
        return;
    }
    let stdout = String::from_utf8_lossy(&prove.stdout);
    assert!(stdout.contains("seccomp-ok"), "{stdout}");
    assert!(stdout.contains("socket errno=EPERM"), "{stdout}");
    assert!(
        stdout.contains("execve errno=EACCES") || stdout.contains("execve errno=EPERM"),
        "{stdout}"
    );
    assert!(
        stdout.contains("open errno=EACCES") || stdout.contains("open errno=EPERM"),
        "{stdout}"
    );
    assert!(stdout.contains("execveat errno=EPERM"), "{stdout}");
    assert!(stdout.contains("stdio-ok"), "{stdout}");
    assert!(stdout.contains("model-ok"), "{stdout}");

    let exec_only = match Command::new(bin).arg("--prove-execve").output() {
        Ok(output) => output,
        Err(err) => panic!("{err}"),
    };
    assert!(
        exec_only.status.success(),
        "prove-execve failed: {} {}",
        String::from_utf8_lossy(&exec_only.stderr),
        String::from_utf8_lossy(&exec_only.stdout)
    );
    let exec_out = String::from_utf8_lossy(&exec_only.stdout);
    assert!(
        exec_out.contains("execve errno=EACCES") || exec_out.contains("execve errno=EPERM"),
        "{exec_out}"
    );
    assert!(exec_out.contains("execveat errno=EPERM"), "{exec_out}");

    let echo = match Command::new(bin)
        .args(["--as", "134217728", "--cpu", "5", "--nproc", "256", "--nofile", "32", "--"])
        .arg("/usr/bin/echo")
        .arg("model-ok")
        .output()
    {
        Ok(output) => output,
        Err(err) => {
            eprintln!("{err}");
            panic!("test failed");
        }
    };
    if !echo.status.success() {
        eprintln!("echo failed: {}", String::from_utf8_lossy(&echo.stderr));
        panic!("test failed");
    }
    let text = String::from_utf8_lossy(&echo.stdout);
    assert!(text.contains("model-ok"), "{text}");
}
