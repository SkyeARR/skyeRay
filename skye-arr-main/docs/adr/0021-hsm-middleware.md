# ADR 0021: HSM middleware

Status: accepted 2026-12-21 by SkyeARR

The token stays policy-agnostic. `adapter-hsm` is the middleware. This process does not open a PKCS#11 session unless `SKYE_PKCS11_MODULE` and `SKYE_PKCS11_PIN` are present at runtime, and it cannot flip a FIPS partition flag.

* The private key is generated on the token with `CKA_SENSITIVE`, `CKA_EXTRACTABLE = false`, and `CKA_DERIVE = false`. This process never reads `CKA_VALUE` from a private key and does not run BIP32 derivation. secp256k1 and BIP32 are non-FIPS; if the partition rejects secp256k1, key generation fails and names that fact.
* `C_Initialize` is called with `CKF_OS_LOCKING_OK` (`0x00000002`) and null mutex callbacks. A null `C_Initialize` argument means the application is single-threaded, which a session pool is not. `CKR_CANT_LOCK` fails closed.
* Login happens when the pool is opened, not once per signature. PKCS#11 applies `C_Login` to every session the application already has with the token. Each extra session is logged in at open; `CKR_USER_ALREADY_LOGGED_IN` (`0x00000100`) is success. `C_Logout` runs once, on drop.
* `SKYE_PKCS11_POOL` is the session count on one module, clamped to 1..=16, default 4. `SKYE_PKCS11_MODULES` is a comma-separated replica list. A replica that does not open is skipped. The call fails only when every module fails. A signature from a replica is kept only when it is low-S and recovers to the first opened module's cached secp256k1 point.
* Chain digests are signed with `CKM_ECDSA` (`0x00001041`). `CKM_ECDSA_SHA1` through `CKM_ECDSA_SHA3_512` (`0x00001042`–`0x0000104A`) are refused. Keccak and the Bitcoin sighash stay outside the token. The token is specified to return `r || s`. A DER `ECDSA-Sig-Value` from a non-compliant module is unpacked here. The token is not asked for DER.
* The middleware forces low-S (`s = n - s` when `s` is above the half order) and then tries recovery ids 0 and 1 against the cached public key. A point that does not parse, or a recovery that does not match, is refused. Ethereum type-2 uses that parity. Bitcoin assembly receives the 64-byte compact form.
* Keys are selected by label. The defaults are `skye-desk-secp256k1` and `skye-desk-ed25519`. `SKYE_PKCS11_SECP_LABEL` and `SKYE_PKCS11_ED25519_LABEL` override them. Two keys of the same curve with no unique label are refused. `rotate_label` generates a new non-extractable key under the new label and leaves the old private key on the token. A restart keeps using the label in the environment.
* Two distinct unexpired approver names and two distinct SHA-256 certificate fingerprints are required before `C_Sign`. This is middleware quorum, not a Luna M-of-N call. The velocity cap is 30 admits per 60 seconds. The audit row is the key label, the replica index, the digest, and the signature.
* A 32-byte chain digest publishes the compressed secp256k1 point. Solana publishes the Ed25519 point. The live send is refused unless that point controls the desk address in policy.
* `PortSigner::rotate` still refuses a passphrase. Software is not a fallback when the HSM was requested.
