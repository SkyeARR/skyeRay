# ADR 0001 — HTTP client for live JSON-RPC

Status: accepted 2026-12-18 by SkyeARR. Option A is the live client. Option B is not taken.

The live path is `adapters/jsonrpc` `HttpsEndpoint`. It speaks HTTPS with rustls 0.23 and the Mozilla root set in `webpki-roots`. The crate forbids `unsafe_code`. rustls 0.23 is the branch that still receives security fixes. Advisories in 2026 against `rustls-webpki` and `webpki-roots` mean a maintained stack is not a risk-free stack. Both options below sit on that same rustls branch.

## Option A — keep the hand-rolled HTTP/1.1 codec

What shipped in this milestone: one deadline for DNS, dial, handshake, write, and read; `Content-Length` read exactly, or until EOF when it is absent; chunked `Transfer-Encoding` rejected before any JSON parse; `Content-Length` together with `Transfer-Encoding` rejected; IPv6 `Host` formed from the parsed address; ALPN offered and checked as `http/1.1` only; an `RpcMethod` allowlist and typed wrappers; timeouts classified separately from transport failure.

- Dependency count added: 0. `rustls` 0.23 and `webpki-roots` are already in the crate. `rustls` is declared with `default-features = true` in `adapters/jsonrpc/Cargo.toml` because the crate uses the default rustls crypto provider. That is not an extra HTTP stack. The connector is `HttpsEndpoint::connect`: one `TcpStream`, one rustls client, no hyper connector, no pool.
- ALPN is offered as `http/1.1` only and checked after the handshake. `h2` is not an accepted protocol on this codec. A future hyper connector would pull `h2` unless `default-features = false` is set on `hyper` and `reqwest` and a test proves the feature set does not include HTTP/2. That cut has not been made because Option B is not accepted.
- `cargo vet`: no new exemptions.
- `unsafe_code = "forbid"`: compatible. This crate has no `unsafe`. rustls itself contains `unsafe`; that does not enter this crate.
- Maintenance: we own framing bugs. HTTP/1.0 and HTTP/1.1 with `Connection: close` is the whole codec. Trailers, compression, and HTTP/2 are out of scope on purpose.

## Option B — replace the codec with hyper or reqwest

`hyper` 1.x with `rustls` 0.23, or `reqwest` 0.12 with `rustls-tls-webpki-roots` and the default TLS features turned off. Neither `hyper` nor `reqwest` is in `Cargo.lock` today.

Dependency graph for a hyper 1 client on rustls 0.23, not yet locked:

* `hyper` 1.x — HTTP types and the client.
* `hyper-util` — connector and `TokioExecutor`.
* `rustls` 0.23 — already in the tree.
* `tokio-rustls` — the rustls handshake on tokio.
* `h2` — HTTP/2, pulled even if the desk only offers `http/1.1` ALPN, unless features are cut and the cut is tested.
* `http` — shared types.
* `bytes` — buffers.
* `http-body` and `http-body-util` — body traits and `Full` / `Incoming`.
* `webpki-roots` — already in the tree.

Transitive crates (`tokio` is already here via `domains/observe`) are on the order of 15–30 new lockfile entries before a reqwest feature tree, which is larger. `reqwest` 0.11 is unmaintained and pulls `hyper` 0.14, which is end of life. Do not add 0.11. `reqwest` 0.12 is the maintained line and still has to be vetted.

`cargo vet`: every new crate needs an audit or another `safe-to-deploy` exemption. The 2026-12-15 report is 181 registry packages, 181 waivers, 0 audits (`scripts/supply-chain-report.sh`). An exemption is not a certification. Adding a hyper tree mid-decision was rejected.

RUSTSEC: `RUSTSEC-2025-0134` affected `reqwest` and `rustls-pemfile` (PEM parsing). This tree does not depend on `reqwest` or `rustls-pemfile`. The hand-rolled client uses `rustls` 0.23 and `webpki-roots` and does not parse PEM at runtime. Moving to reqwest would import that history and the need to track it. `hyper` 0.14's maintenance state is a reason to refuse the old stack, not a reason to take hyper 1 without a vet pass.

* `unsafe_code = "forbid"`: this crate can stay free of `unsafe` if it only calls the safe API. hyper and tokio contain `unsafe`. That is the same shape as depending on rustls.
* Maintenance: framing bugs move upstream. The allowlist, the timeout-is-not-failure rule, and the "no payload in the error" rule would still be ours. We would still pin rustls 0.23.

## Decision

Accepted. Option A stays. The hand-rolled HTTPS/1.1 codec is the client the desk dials. Option B (hyper or reqwest) is refused: it is a new trust root, and this acceptance does not add an unaudited HTTP stack or a `cargo vet` exemption.

Recommendation, not a resolution: stay on Option A for this milestone. Option B is the more common production client, and it is the advanced default for "stop maintaining a codec". It loses to two invariants: no new HTTP stack in this milestone, and no new trust root without an audit. The vet cost is real (zero audits in `audits.toml`). Option A is what the tests cover, including deadlines, exact `Content-Length`, and the status token.

`HttpsEndpoint::get` is a GET on that same codec for the Bitcoin tip read in ADR 0007. It is not Option B.

## Consequences

The codec remains ours. Framing bugs remain ours. A later acceptance of Option B is a lockfile diff, a vet diff, and a rewrite of `https_exchange`, not a silent dependency.
