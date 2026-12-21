# Key rotation

The default live signer is `hsm` at `hsm://desk/signer`. HSM keys rotate on the token. `skye --rotate-keys` refuses that backend.

KMS rotation is the operator sidecar's job. This process does not hold that private key.

A software seal is not the default live signer. When an operator explicitly opens software, `skye --rotate-keys` needs `SKYE_SIGNER_PASSPHRASE` of at least 8 characters and writes a new sealed key.

`skye --provision` reports whether the PKCS#11 module file and PIN are present. It does not open the token and it does not print the PIN.
