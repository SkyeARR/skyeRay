# Key rotation

The default live signer is `hsm` at `hsm://desk/signer`. HSM keys rotate on the token by label (`rotate_label`). The old private key stays on the token and is not exported. After a restart, set `SKYE_PKCS11_SECP_LABEL` to the new label. The default label is `skye-desk-secp256k1`. Two unlabeled keys of the same curve are refused. `skye --rotate-keys` refuses a passphrase rotation of that backend. secp256k1 and BIP32 are non-FIPS. This process does not derive BIP32 keys. A FIPS partition must have secp256k1 enabled or key generation fails.

KMS rotation is the operator sidecar's job. This process does not hold that private key.

A software seal is not the default live signer. When an operator explicitly opens software, `skye --rotate-keys` needs `SKYE_SIGNER_PASSPHRASE` of at least 8 characters and writes a new sealed key.

`skye --provision` reports whether the PKCS#11 module file and PIN are present. It does not open the token and it does not print the PIN.
