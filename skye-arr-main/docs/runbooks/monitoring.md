# Monitoring

`skye --health` prints the default-desk gate line: network, signer, chain, ready, venue keys, offline, and whether `SKYE_PKCS11_MODULE` is set.

The resident loop prints JSON health and Prometheus text:

- `skye_ticks_total`
- `skye_executions_total`
- `skye_broadcasts_total`
- `skye_sends_total`

A ready value of `0` means a send gate is closed. The usual closed gates are `SKYE_OFFLINE=1`, `SKYE_BROADCAST=0`, a missing PKCS#11 module or PIN, a missing KMS sidecar, a missed tagged price, or a missing funding signature. The PIN is not printed.

Default CI stays offline and does not send.
