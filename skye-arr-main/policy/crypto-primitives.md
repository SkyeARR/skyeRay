# Crypto primitives

The application does not manage TLS record-layer AEAD nonces. TLS 1.3 forms the per-record nonce by taking the 64-bit sequence number, padding it to `iv_length`, and XORing it with the static `client_write_iv` or `server_write_iv` (RFC 8446 §5.3). There is no explicit nonce on the wire. `rustls` owns that derivation, which is why this repository trusts `rustls` for the record layer. This note is not an HTTP-stack decision. The codec choice stays in `docs/adr/0001-http-stack.md` and that file stays `Status: proposed`.
