# ZFS permanence, holds, streams, and capacity

## Contents

- [Dataset and file layout](#dataset-and-file-layout)
- [Commit, snapshot, hold, and bookmark sequence](#commit-snapshot-hold-and-bookmark-sequence)
- [What holds prove—and what they do not](#what-holds-proveand-what-they-do-not)
- [Incremental streams and checksums](#incremental-streams-and-checksums)
- [Receive policy and append-only replicas](#receive-policy-and-append-only-replicas)
- [No-pruning capacity and failure handling](#no-pruning-capacity-and-failure-handling)
- [Verification matrix](#verification-matrix)

Authorities: OpenZFS `zfs-hold(8)`, `zfs-send(8)`, `zfs-bookmark(8)`, and OpenZFS checksum documentation. Pin the installed OpenZFS release (`zfs version`) in evidence because delegation and feature support vary by version and platform.

## Dataset and file layout

Use a dedicated ZFS filesystem dataset, separate from home directories and scratch space:

```text
tank/skyeray/record/
  entries/00000000000000000001.json
  flows/...
  HEAD.json
  manifests/
```

Recommended dataset properties (confirm pool features before applying):

```bash
zfs create -o checksum=sha256 -o compression=zstd -o atime=off tank/skyeray/record
# Optional native dataset encryption: zfs create -o encryption=on -o keyformat=passphrase ... 
# Prefer ZFS native encryption plus field-level AES-256-GCM: defense in depth without exposing plaintext fields.
zfs set snapdir=hidden tank/skyeray/record
```

Field-level encryption still protects private economics when a reader has local filesystem snapshot access. Native ZFS encryption protects dataset blocks and enables raw encrypted replication, but an unlocked local mount is readable to authorized local users.

For historical MCP reads, mount snapshot access read-only via snapshot paths or ordinary files, or read canonical local entries and check ZFS metadata. Do not clone snapshots into writable datasets for ordinary queries. Never allow the MCP process's delegated ZFS permissions to include `destroy`, `hold` release, or dataset admin; read verification needs only local file reads and (where permitted) `zfs holds` / `zfs list` execution. Test delegated `zfs` CLI visibility for non-root users on the target host.

## Commit, snapshot, hold, and bookmark sequence

For tick `N` (zero-padded 20 digits):

```bash
# Application already wrote/fsynced entries/<N>.json atomically without replacing an old file.
SNAP="tank/skyeray/record@tick-00000000000000000001"
zfs snapshot "$SNAP"
zfs hold skye-record "$SNAP"
zfs bookmark "$SNAP" "tank/skyeray/record#tick-00000000000000000001"
zfs holds -H "$SNAP"
zfs list -H -o name,creation,used "$SNAP"
```

Then publish `HEAD.json` atomically and fsync the parent directory. On startup or verification, require:

1. Canonical entry file bytes and `entry_hash` match.
2. Snapshot object exists (`zfs list -H -o name "$SNAP"`).
3. `zfs holds -H "$SNAP"` contains exact tag `skye-record` (check tab-separated tag field, not substring matches in timestamps).
4. Bookmark `#tick-...` exists when replication policy uses bookmarks; a missing bookmark blocks incremental replication readiness and spawns a repair child claim, while never deleting the held snapshot.

Snapshots are atomic per dataset, not atomic across an arbitrary tree of separate datasets. Keep a tick's entry, flow slice, index manifest, and ciphertext commitment in one dataset or store a cross-dataset manifest inside the snapshotted root with child dataset creation IDs and verify the whole set. SQLite indexes, if used, are rebuildable query accelerators—never the source of truth. Commit files first; snapshot captures the consistent filesystem state.

Snapshotting every resident-loop tick is a concrete policy requirement. Benchmark actual tick rate, snapshot count, metadata size, `zpool iostat`, and hold/bookmark growth on the target pool. Never silently batch ticks and call the batch "one snapshot per tick." If the operator later changes cadence, record that policy revision and retain bi-temporal linkage.

## What holds prove—and what they do not

OpenZFS `zfs-hold(8)` specifies: when a hold exists on a snapshot, `zfs destroy` of that snapshot fails with **EBUSY**. Holds are user-reference tags in the snapshot's namespace; tags must be unique there.

- Holds prevent accidental or unauthorized *snapshot* destruction through ordinary `zfs destroy` without release.
- A privileged root administrator can run `zfs release` or destroy pools/datasets; holds are not immutable WORM hardware and do not stop `rm` of live un-snapshotted files between ticks.
- Delegated non-root roles should receive `snapshot,hold,bookmark,send` or modern equivalents as needed, and must not receive `hold` release/destruction/admin rights for routine services. Note: OpenZFS permission granularity for hold vs release and delegation semantics must be tested with `zfs allow` on the actual version; do not guess privilege separation from command names alone.
- Protect off-host history with independent retention policy and append-only receive rights. Test restoration from an offline/replica pool; local snapshots alone are not disaster recovery.

Sacrificial verification only (never run against a ledger snapshot needed in production):

```bash
zfs snapshot tank/skyeray/scratch@hold-test
zfs hold skye-record tank/skyeray/scratch@hold-test
# Expected nonzero exit and EBUSY ("dataset is busy"):
zfs destroy tank/skyeray/scratch@hold-test
# Verify it still exists, then clean up in a non-ledger scratch area only.
zfs holds -H tank/skyeray/scratch@hold-test
```

Record stderr, exit code, OS (`errno` may appear as "cannot destroy snapshot: dataset is busy"), and OpenZFS version. Do not fabricate an EBUSY test on a machine without ZFS; label it `UNVERIFIED[not-run:no-zfs]`.

## Incremental streams and checksums

Create a bookmark at every retained replication checkpoint. Bookmarks can serve as the incremental source of `zfs send` even where a compact bookmark reference is preferable:

```bash
# Full initial raw encrypted stream (-w) with holds (-h). Never add -U.
zfs send -w -h tank/skyeray/record@tick-00000000000000000001 > base.zfs

# Incremental -i from an earlier snapshot or bookmark to a newer snapshot.
zfs send -w -h -i tank/skyeray/record#tick-00000000000000000001 \
  tank/skyeray/record@tick-00000000000000000002 > inc-1-2.zfs
```

`-i` sends one incremental delta; `-I` packages all intermediary snapshots between two snapshots. Choose explicitly from replication requirements. Confirm the receiving dataset has the matching incremental history and that `-w` stream encryption keys/properties match operator key custody. OpenZFS manual notes raw send (`-w`) of an encrypted dataset backs up data as stored on disk without requiring keys loaded; without `-w`, data is sent unencrypted (decrypted) and re-encrypted on receipt, breaking raw incremental continuity. `-U` explicitly allows sending encrypted data unencrypted—prohibit it for the ledger.

Raw encrypted send and redacted send cannot be combined, per `zfs-send(8)`. Never use redacted streams as canonical Record Domain backups; redaction deliberately omits blocks and violates complete replay.

Checksum distinctions matter:

- ZFS block checksums (`checksum=sha256`) protect stored blocks against corruption; a pool with redundant copies can self-heal on scrub/read. Run periodic `zpool scrub` and record scrub results (`zpool status -x`), but scrub is scheduled evidence, not continuous proof.
- `zfs send` streams carry internal stream checksums (OpenZFS documentation identifies Fletcher-4 for send streams historically), which detect transport corruption but are **not** a cryptographic SHA-256 authentication proof against an attacker modifying the stream and checksums.
- Therefore hash every exported stream file with **SHA-256**, bind that digest into a signed/HMAC-authenticated manifest containing `{stream_name, from_snapshot_or_bookmark, to_snapshot, size_bytes, sha256, entry_root_hash, zfs_version}`, and verify SHA-256 before receive. A bare SHA-256 sidecar transported over the same untrusted channel proves accidental integrity, not origin authenticity; anchor the manifest hash in an independent owner-signed log or append-only remote log.

For reliable shell hashing, enable `set -euo pipefail`; write to a temporary file on the destination, compute and verify SHA-256 against the authenticated manifest, and only then receive. If streaming directly into `zfs receive`, use a pipeline with `pipefail`, `tee` through a SHA-256 sink/manifest verifier, and `-s` resumable receive where supported; never advance your local replication manifest until receive completes cleanly and snapshot identity is verified on target. Store stream files only if capacity policy explicitly budgets them—otherwise hash in flight and rely on verified received snapshots.

## Receive policy and append-only replicas

Never use `zfs receive -F` on a replica of a no-pruning ledger: `-F` rolls back or permits destruction semantics that can remove newer state on the receiving filesystem. Use `-u` where mounting on receive is undesired (encrypted raw streams may also default to prompt key location). Verify exact flag interaction with your OpenZFS version and test receive into a scratch pool.

Use a dedicated replication account and modern least-privilege delegations where supported: `send:raw` (or `send` only when not encrypted and accepted explicitly), `send` source visibility, `bookmark`, `hold` as needed on source; `receive:append`, `create`, `mount`/`readonly` as needed on target. OpenZFS documentation for append-only replication explains that `receive:append` permits adding received snapshots without destructive receive rewrites. Confirm support locally via `zfs allow` and actual denied-receive negative tests; older releases lack some modern grants. A receive account must not be able to run unrestricted `destroy`.

Do not run off-host SSH or network replication inside the MCP server process. Producers/replication workers ship streams asynchronously in the real-time/operations plane; the MCP server only reads local replicated state and local manifests. Historical verification never initiates replication or SSH.

## No-pruning capacity and failure handling

No-pruning rules apply equally to failed ticks, dropped-lane episodes, refused orders, orphan/abandoned bank observations, and failed snapshots. A refused trade is data explaining system stance, not garbage.

Capacity controller states (integer thresholds in config):

- `NORMAL`: free bytes comfortably above `reserve_floor + growth_horizon_est`.
- `WARNING`: alert operator, accelerate off-host replication verification, refuse optional heavy local analytics/index rebuilds, continue per-tick commits.
- `RESERVE_GUARD`: free bytes at/below reserve floor or emergency append budget; stop starting new trading activity and nonessential local indexing. Continue compact mandatory refusal/heartbeat commits from the emergency reserve. Never delete snapshots or truncate flow logs to leave `RESERVE_GUARD`.
- `COMMIT_FAILED` (any tick): fsync, snapshot, hold, bookmark, or hash verification failure halts live execution immediately and emits structured refusal telemetry through an already-open, pre-confinement alert channel. Diagnostics and read-only historical MCP calls continue against last verified range; `verify_chain` on the broken/uncommitted range returns `False`.

If law/policy later requires erasure and the operator demands literal no-pruning, surface that as a policy conflict requiring a recorded scope limit—not silent deletion. Cryptographic key erasure makes future decryption impossible while leaving permanent ciphertext unrecoverable and undermining claims that the record remains reproducible; never equate the two without explicit operator acceptance.

## Verification matrix

Minimum claims on a ZFS-capable test pool (all `UNVERIFIED` until executed there):

- Snapshot+hold present for every contiguous tick; killing writer between file commit and snapshot is recovered without byte rewrite.
- `zfs destroy` on held snapshot fails EBUSY; a deliberately released scratch hold demonstrates the negative control that the test can detect failure.
- `verify_chain` returns False when hold tag is missing even if file hash chain is intact, and False on broken file hash chain even when ZFS holds exist.
- Incremental send from a bookmark receives cleanly without `-F`, manifest SHA-256 mismatch aborts before receive, and `-w` raw encrypted receive preserves decryptability only for key holders.
- Delegated service identity cannot release holds, run destructive receive, or delete snapshots; negative commands fail and are logged outside test assertions only as expected stderr.
- Abrupt power/process kill simulation (SIGKILL at injected fault points) leaves either last complete tick or a recoverable exact-tail state, never a silently advanced `HEAD.json` pointing to unverified ZFS state.
