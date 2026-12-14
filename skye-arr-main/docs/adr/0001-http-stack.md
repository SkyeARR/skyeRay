# ADR 0001 — HTTP client for live JSON-RPC

Status: proposed. This milestone hardens the hand-rolled client. It does not replace it. The owner chooses.

The live path is `adapters/jsonrpc` `HttpsEndpoint`. It speaks HTTPS with rustls 0.23 and the Mozilla root set in `webpki-roots`. The crate forbids `unsafe_code`. rustls 0.23 is the branch that still receives security fixes. Advisories in 2026 against `rustls-webpki` and `webpki-roots` mean a maintained stack is not a risk-free stack. Both options below sit on that same rustls branch.

## Option A — keep the hand-rolled HTTP/1.1 codec

What shipped in this milestone: one deadline for DNS, dial, handshake, write, and read; `Content-Length` read exactly, or until EOF when it is absent; chunked `Transfer-Encoding` rejected before any JSON parse; `Content-Length` together with `Transfer-Encoding` rejected; IPv6 `Host` formed from the parsed address; ALPN offered and checked as `http/1.1` only; an `RpcMethod` allowlist and typed wrappers; timeouts classified separately from transport failure.

- Dependency count added: 0. `rustls` 0.23 and `webpki-roots` are already in the crate.
- `cargo vet`: no new exemptions.
- `unsafe_code = "forbid"`: compatible. This crate has no `unsafe`. rustls itself contains `unsafe`; that does not enter this crate.
- Maintenance: we own framing bugs. HTTP/1.0 and HTTP/1.1 with `Connection: close` is the whole codec. Trailers, compression, and HTTP/2 are out of scope on purpose.

## Option B — replace the codec with hyper or reqwest

`hyper` 1 with `rustls` 0.23, or `reqwest` 0.12 with `rustls-tls-webpki-roots` and default TLS features off.

- Dependency count added: `hyper` and `reqwest` are not in `Cargo.lock` today. `tokio` already is, via `domains/observe`. A hyper client still pulls `hyper`, `hyper-util`, `http`, `http-body`, `http-body-util`, `bytes`, and `tokio-rustls`, plus their transitive crates (on the order of 15–30 new lockfile entries, not counting a reqwest feature tree that is larger). The exact number is a lockfile diff this milestone did not take.
- `cargo vet`: every new crate needs an audit or another `safe-to-deploy` exemption. Baseline exemptions are waivers, not audits. Adding them mid-milestone was rejected.
- `unsafe_code = "forbid"`: this crate can stay free of `unsafe` if it only calls the safe API. hyper and tokio contain `unsafe`. That is the same shape as depending on rustls.
- Maintenance: framing bugs move upstream. The allowlist, the timeout-is-not-failure rule, and the "no payload in the error" rule would still be ours. We would still have to pin rustls 0.23.

## Decision

Not taken here. Option A is what the tests cover. Option B is a follow-on if the owner wants to stop maintaining the codec.
