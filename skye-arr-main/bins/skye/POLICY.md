production

This binary loads `policy/desk-live.yaml`, wires the live chain factories, and runs the resident loop. It does not reimplement a domain rule. A send happens only after the policy gates.

Posture: The no-argument desk is the gated live path. An unprovisioned or offline boot holds and does not send. `--dry-run` signs and does not send. The HSM token stays closed until a PKCS#11 module and PIN are present. Do not put a PIN, token backup, or live key in this repository.
