//! Builds `skye-arr-main/zig` and links `libskye_zig`.

#![allow(missing_docs)]

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into()));
    let zig_dir = manifest.join("..");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap_or_else(|_| "target/skye-zig".into()));
    let zig = env::var("ZIG").unwrap_or_else(|_| "zig".into());
    let status = Command::new(zig)
        .arg("build")
        .arg("-Doptimize=ReleaseFast")
        .arg("--prefix")
        .arg(&out)
        .current_dir(&zig_dir)
        .status();
    let built = matches!(status, Ok(status) if status.success());
    if !built {
        eprintln!("zig build failed in skye-arr-main/zig");
        std::process::exit(1);
    }
    let lib_dir = out.join("lib");
    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=static=skye_zig");
    println!("cargo:rerun-if-changed=../build.zig");
    println!("cargo:rerun-if-changed=../lib.zig");
    println!("cargo:rerun-if-changed=../hash.zig");
    println!("cargo:rerun-if-changed=../tx.zig");
    println!("cargo:rerun-if-changed=../messaging.zig");
    println!("cargo:rerun-if-changed=../pkcs11.zig");
}
