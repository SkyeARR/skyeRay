# skye dashboard

Read-only desk view on `127.0.0.1`. It does not sign, broadcast, decrypt, approve, or move funds. No-argument `skye` is unchanged.

```sh
scripts/run-dashboard.sh
scripts/run-dashboard.sh --fixture
scripts/verify-dashboard.sh
```

The process prints `dashboard=`, `bind=127.0.0.1:<port>`, and `send=closed`. The session token is in the URL fragment. Treat the URL like a password.

See the architecture comments in `bins/skye/src/dashboard.rs` and `bins/skye/src/dashboard/feed.rs`.
