# ADR 0003 — Signer backends

* Status: accepted 2026-12-18 by SkyeARR
* Date: 2026-12-15
* Deciders: SkyeARR (owner). Accepted.

## Context

Signer is software-only. `adapters/signer` is a separate software Ed25519 key sealed with Argon2id and XChaCha20-Poly1305 and zeroized on rotate/destroy. The KMS backend is an HTTP sidecar that does not hold the private key; there is no enclave.

The software signer remains the default. The sidecar speaks plaintext `http://` to an operator process. That is a transport, not a KMS API, and it has no key-reference grammar.

## Decision

`Signer` stays `port_signer::PortSigner` for the software and sidecar backends. A second trait, compiled only with `--features kms`, is the KMS digest signer: `sign(&self, digest: &[u8])`.

Backends in scope: software (shipped), AWS KMS (Ed25519), GCP KMS (Ed25519), PKCS#11 HSM. Prior art is `solana-keychain`'s feature-gated backends and `alloy`'s `Signer` / `TxSigner` split.

KMS signing is async (`aws_sdk_kms::Client::sign(...).send().await`). The trait in this tree is synchronous because the AWS client is not linked. The feature documents that cost. Key references are `aws-kms://arn:...` and `gcp-kms://...`. An unknown scheme is refused. `MockKmsSigner` returns a fixed signature and does not open a socket.

Invariant: the private key never leaves the KMS or HSM. This process sees a signature, not key bytes.

`aws-sdk-kms` is not a dependency. It is a new trust root (smithy runtime and its HTTP stack) and needs `safe-to-deploy` audits. Adding it silently would violate the dependency rule. The feature flag's doc comment records the vet cost. The owner signs the dependency before it is added.

Rejected: calling AWS from the default build. Tests would need credentials, and the lockfile would grow without an audit.

Rejected: treating the plaintext sidecar as AWS KMS. It is not SigV4, not an ARN, and not async.

Advanced raise: a key-reference parser with a test that fails if an unknown scheme is accepted, instead of an unparsed string passed to the sidecar.

## Consequences

`cargo test -p adapter-signer --features kms` is part of the clippy and test gates. The default build does not compile the parser. Software remains the default.

## Open questions

Answered by the owner:

* Do not take the `aws-sdk-kms` vet cost. The signer pathway is the HSM reference in `policy/desk-vault.sops.yaml` (`hsm://desk/signer`). The token is unopened. This acceptance does not claim a PKCS#11 session is loaded.
* The async KMS trait stays beside `PortSigner::sign`. It does not replace it.
