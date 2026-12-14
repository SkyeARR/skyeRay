#![no_main]

// Unit tests unwrap on purpose. Without cfg(test) the library target still denies unwrap, expect, and panic.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    adapter_bundle::fuzz_manifest(data);
});
