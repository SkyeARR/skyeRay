# Incident response

1. Set `SKYE_BROADCAST=0` or `SKYE_OFFLINE=1` and stop the desk process.
2. Read the journal under the policy journal directory. Broadcast lines name the act. They do not contain a private key or a raw payload.
3. If a transaction id is known, run `SKYE_TXID=<id> skye --reconcile` on a provisioned host. Offline reconcile prints `reconcile=offline` and does not dial.
4. If a venue order may be open, run `skye --venue-status` with the venue keys present.
5. Rotate or retire the signer with the path in `key-rotation.md`.
6. Do not open a public issue with a live key, PIN, or API secret.
