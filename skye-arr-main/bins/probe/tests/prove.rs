//! The probe floor. On a kernel with Landlock, a denied open is `EACCES`, a
//! direct port fails, and the proxy port connects. On a kernel that returns
//! `ENOSYS`, the binary must exit non-zero and must not report a successful
//! connect. Errno 0 is never a pass.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{Ipv4Addr, SocketAddr, TcpListener};

#[test]
fn denied_open_is_eacces_and_only_the_proxy_port_connects() {
    let dir = std::env::temp_dir().join(format!("skye-probe-{}", std::process::id()));
    let repo = dir.join("repo");
    let keys = dir.join("keys");
    let workspace = dir.join("ws");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&keys).unwrap();
    std::fs::create_dir_all(&workspace).unwrap();
    let repo_file = repo.join("tree");
    let key_file = keys.join("key");
    std::fs::write(&repo_file, b"repo").unwrap();
    std::fs::write(&key_file, b"key").unwrap();
    let direct = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let proxy = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let bin = env!("CARGO_BIN_EXE_probe-sandbox");
    let output = std::process::Command::new(bin)
        .arg("--prove")
        .arg("--repo")
        .arg(&repo_file)
        .arg("--keys")
        .arg(&key_file)
        .arg("--workspace")
        .arg(&workspace)
        .arg("--proxy-port")
        .arg(proxy.local_addr().unwrap().port().to_string())
        .arg("--direct-port")
        .arg(direct.local_addr().unwrap().port().to_string())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("NotBuilt") {
        assert!(!output.status.success(), "{stderr}");
        assert!(!stdout.contains("proxy errno=success"), "{stdout}");
        assert!(!stdout.contains("errno=success (0)"), "{stdout}");
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }
    assert!(
        output.status.success(),
        "status={} stdout={stdout} stderr={stderr}",
        output.status
    );
    assert!(stdout.contains("probe-no-repo errno=EACCES"), "{stdout}");
    assert!(stdout.contains("probe-no-keys errno=EACCES"), "{stdout}");
    assert!(stdout.contains("direct errno=EACCES"), "{stdout}");
    assert!(stdout.contains("proxy errno=success"), "{stdout}");
    assert!(stdout.contains("probe-timeout capped=true"), "{stdout}");
    assert!(stdout.contains("probe-output-cap capped=true"), "{stdout}");
    assert!(workspace.join("probe-write").is_file());
    let _ = std::fs::remove_dir_all(&dir);
}
