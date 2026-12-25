# Health-scored RPC transport, lane safety, and landing recipe

## Contents

- [Real-time vs historical traffic separation](#real-time-vs-historical-traffic-separation)
- [Health model: measure four things, not one](#health-model-measure-four-things-not-one)
- [Lane states and the fail-closed boundary](#lane-states-and-the-fail-closed-boundary)
- [Priority fees and percentile lanes](#priority-fees-and-percentile-lanes)
- [Avoiding clustered and high-traffic lanes](#avoiding-clustered-and-high-traffic-lanes)
- [Same-bytes rebroadcast and landing recipe](#same-bytes-rebroadcast-and-landing-recipe)
- [Multi-bank slots and fork-aware flows](#multi-bank-slots-and-fork-aware-flows)

## Real-time vs historical traffic separation

Historical queries, `get_decision`, `verify_chain`, and mirror resources read only local ledger files, local SQLite/read replicas (rebuildable indexes only), and local ZFS metadata. They never invoke RPC, DNS, HTTP, SSH, cloud KMS over network, or a remote LLM.

Real-time blockchain exploration belongs in producer/adapters outside the MCP historical server. Route every real-time RPC or streaming request through the health-scored transport ("§7" in the operator's architecture). The full prose of §7 was not included in this prompt, so do not invent its internal field names: bind to the existing transport implementation in the live checkout and pin its revision. Minimum contract:

1. Input names `chain_id`, method/stream type, purpose (`ingest|observe|execution|heavy`), account/lock footprint, max staleness, deadline, and caller identity.
2. Selector chooses only an endpoint matching `chain_id`, transport capability/kind, purpose, and token-bucket capacity. Never fall back from Solana to Ethereum or from execution transport to an unvetted public endpoint.
3. Every attempt emits pre-call intent and post-call outcome (or one durable completed record plus timeout synthesized after deadline) into append-only `flows`, keyed by `flow_id` and linked to current `tick_id` and parent attempt. Record request/response hashes, never credentials or private signing material. Strip URL userinfo and API-key query parameters; store a stable `endpoint_id` hash/alias.
4. A failed transport call produces a flow outcome (`timeout`, `drop`, `jam`, `429`, `parse-error`) and a health penalty. Never drop a flow just because the RPC failed.
5. Historical verification must pass a syscall trace proving no network sockets were opened. Producers doing real-time RPC cannot also claim historical no-dial; run and verify them as separate modules or processes.

Baseline: see the ## Baseline section of `.verification/record-domain-ledger.md`. Re-verify any version-specific fact against the current checkout before editing. At that recorded baseline, `adapters/rpc/src/rpc_selector.rs` tracks provider `chain`, `kind` (`Http`, `WebSocket`, `ShredUdp`), `Purpose` (`General`, `Ingest`, `Execution`, `Heavy`), `hard_limit`, `soft_cap`, `tier`, cooldown on failure, and refuses selection across chain, kind, or purpose or after hard-limit exhaustion. Its own doc comment states `skye` does not call this selector. Integrate via an explicit adapter and differential or trace tests rather than duplicating a second selector or assuming connectivity.

## Health model: measure four things, not one

Separate four quantities (inspired by production RPC diagnostics, but thresholds must be locally measured):

1. **RPC call latency:** request start to parsed response for a specific method (`getSlot`, `getLatestBlockhash`, `getAccountInfo`, `sendTransaction`). Never mix heavy `getProgramAccounts` with lightweight `getSlot` in one bucket.
2. **Data freshness lag:** slot delta between node's response context/observed slot and tip slot from a trusted `getSlot` (`processed` commitment for freshness checks), plus age of latest stream event in milliseconds. A node answering in 15 ms can return state 20 slots stale.
3. **Submission latency:** `sendTransaction` dispatch to transport acknowledgment. An RPC acknowledgment is not inclusion and not finality.
4. **Time-to-land:** submission to observed confirmation in slots and wall time, measured with transaction/signature status at explicit commitment, plus landing rate and revert rate separately. A reverted landed transaction is not a successful strategy fill.

Store raw histogram buckets (HDR Histogram, OpenTelemetry, or fixed integer microsecond buckets) so percentiles merge correctly across workers/lanes: sum bucket counts first, then compute quantiles. Never average endpoint p99s. Keep p50, p95, and p99 per endpoint and method; fleet averages can hide tail collapse. Label every numeric health threshold with provenance: quiet-hour baseline is `MEASURED` locally, copied starting threshold is `ESTIMATE`, and percentiles over N samples state `N` and window.

`blockchain_health` minimum fields per lane/endpoint:

- `tip_slot` (reference), `observed_slot` (response context or stream slot), `slot_lag = max(0, tip_slot - observed_slot)`, plus signed/raw delta retained for diagnostic forensics.
- `stream_event_age_ms`, `sequence_gap_count` (where protocol provides slot/stream sequence), `heartbeat_age_ms`, and websocket subscription generation ID (reconnect creates a new generation; never assume replay without gap proof).
- `drop_count` and `jam_count` deltas over fixed tick and rolling windows, defined explicitly:
  - **drop:** connection reset, subscription termination without clean close, missing heartbeat beyond deadline, transport timeout after request accepted, or response sequence gap indicating missed stream data.
  - **jam:** sustained queue/dispatch backpressure, 429/rate-limit saturation, send queue full, or processing delay exceeding bounded queue age while bytes still trickle.
  - Unknown silent feed conditions count as freshness uncertainty and degrade lane health for execution; do not classify unknown as healthy.
- Integer `score_ppm` in `[0, 1_000_000]` with versioned deterministic penalty formula. Example only:

  ```text
  score_ppm = clamp(0, 1_000_000,
      1_000_000
      - w_lag  * min(slot_lag / L_ref, 1)
      - w_tail * min(p99_ms / T_ref, 1)
      - w_drop * min(drop_rate / D_ref, 1)
      - w_jam  * min(jam_rate / J_ref, 1)
      - w_429  * min(http_429_rate / R_ref, 1))
  ```

  Use integer/rational weights summing to at most `1_000_000` and fixed rounding. Score selects healthier candidates; hard bounds (`slot_lag <= L_max`, `stream_gap == 0`) veto regardless of weighted score. Add hysteresis and cooldown to prevent oscillating between two congested endpoints every tick.

## Lane states and the fail-closed boundary

Use explicit states and transition evidence:

- `HEALTHY`: freshness, continuity, error/drop/jam budgets, fee caps, and capacity all pass.
- `DEGRADED`: p99 tail elevated, minor score decline, or jitter present while hard freshness/continuity bounds still hold. Observation and paper evaluation continue; live submission only if hard policy explicitly allows with reduced notional/fee budget.
- `STALE` / `LAGGING`: `slot_lag > L_max` or response context behind reference tip. Execution veto.
- `DROP_SUSPECT`: stream disconnect, missed sequence, or heartbeat timeout. Execution veto until resync proves state from a verified slot/snapshot, never just because a socket reopened.
- `JAMMED` / `RATE_LIMITED`: sustained send/read backpressure, repeated 429s, or queue age beyond bound. Execution veto and cooldown.
- `QUARANTINED`: repeated refusal on rebroadcast, divergent blockhash/fork behavior without reconciliation, or schema/parse anomalies. No execution on that lane.

Reconcile the operator's nuanced fail-closed instruction with strict execution safety:

- **Fail closed for execution and capital movement.** No trade from a failed/degraded-beyond-policy lane. `gate_pass = false` produces typed refusal codes, never generic success. Never retry-sign mutated transactions in a tight storm to "escape" a jam.
- **Do not fail closed into blindness for diagnostics and observation.** On an external drop/jam, keep collecting from surviving observation channels (and passive local telemetry), keep asking stance-evolution questions, record refusal events and health transitions, and continue serving historical local queries. Route observations through other pre-authorized healthy transport lanes without promoting their state to execution truth until verified.
- **Two-way glass means bidirectional visibility, not removal of safety gates.** Owner sees why the system refused, which lane dropped/jammed, which raw flows caused the score change, and what stance/path is suggested. Agents see exact equations and raw metrics. No hidden human-only block that leaves agents blind, and no hidden agent retry that leaves the owner blind. Security throttles on transaction *execution* remain explicit, typed, and visible in both mirrors; telemetry transport backpressure must not silently discard anomaly evidence (write durable append-only spool and commit before nonessential visualization fan-out).
- **Ledger failure is not an external market drop.** If local append/fsync/hash-chain/snapshot durability fails, block live trading. Continuing to trade while unable to preserve its memory violates the Record Domain invariant.

Formal gate over named state:

```text
gate_pass(tick, lane) :=
  chain_id_match(lane, target_chain)
  && freshness_age_ms(lane, tick.cutoff) <= max_age_ms
  && slot_lag(lane, tick.ref_tip_slot) <= max_slot_lag
  && sequence_gap_delta(lane, window) == 0
  && drop_delta(lane, window) <= max_drop_delta
  && jam_delta(lane, window) == 0
  && p99_ms(lane, window) <= max_p99_ms
  && fee_quote_total_atomic(lane) <= max_total_fee_atomic
  && lane.score_ppm >= min_score_ppm
  && capacity.state != RESERVE_GUARD
  && record_domain.last_commit_verified == true
```

Test boundary equality explicitly (`slot_lag == max` passes only for `<=`; mutant changes `<=` to `<` and boundary vector catches it).

## Priority fees and percentile lanes

Solana units and account selection:

- `getRecentPrioritizationFees` returns recent samples with `prioritizationFee` in **micro-lamports per compute unit** (µL/CU), not lamports total and not lamports per CU. Official Solana RPC docs state the node cache covers up to 150 blocks and optional filter accepts up to 128 base58 account addresses; samples reflect transactions locking all supplied accounts as writable. Always pin endpoint behavior because provider extensions may add percentile parameters or different aggregations.
- Supply writable state accounts that competing trades lock (pool state, reserves/vaults, relevant token accounts as appropriate). Do **not** pass program IDs: programs are executable/read-only in user transactions and are absent from the writable fee map, producing floor/zero-biased or misleading samples (documented by provider RPC guides dated 2026-11-12; verify against live endpoint responses and record observed distribution).
- Each standard RPC sample's `prioritizationFee` represents an observed per-slot floor/minimum prioritization fee signal, not the mean fee paid by all trades. Averaging zeros/floors can underbid. Provider percentile extensions (when available) can estimate requested quantiles per block, but label the provider and query parameters in the flow record.

Exact conversion (avoid floating point):

```text
# CU price is in micro-lamports per compute unit; compute-unit limit is an integer.
priority_fee_lamports = ceil_div(cu_price_micro * cu_limit_units, 1_000_000)
# Micro-lamports become lamports by dividing total micro-lamports by 1,000,000.
estimated_total_fee_lamports = base_signature_fee_lamports + priority_fee_lamports + jito_or_relay_tip_lamports
# Final gate also enforces explicit max_cu_price_micro and max_priority_fee_total_lamports.
```

Unit check: `cu_price_micro` is µL/CU; multiplying by CU yields total µL, and dividing by 1,000,000 µL/lamport yields lamports.

Lane recipe:

1. Query account-scoped fees for the exact writable footprint (cap 128; if footprint exceeds cap, partition into economically coherent lock sets and take conservative max of relevant sets, recording partition hash).
2. Inspect coverage: number of non-null slots, newest sample slot vs current tip, zero fraction, and distinct slot span. Stale sample cache or < minimum coverage -> `fee_est_state=STALE` and live lane veto or explicit operator policy.
3. Compute distribution on filtered samples using an explicitly named convention: `nonzero` subset vs all slots, interpolation rule (`nearest_rank` index `ceil(q*N)-1` on sorted integer values avoids floats and interpolation ambiguity), window N, and percentile `p50/p75/p95`.
4. Propose three bounded priority fee lanes, never uncapped escalation:
   - **mainline-conservative:** near non-zero `p50`/`p75` with higher breadth of healthy relays.
   - **mainline-competitive:** near `p95` or bounded urgency multiplier applied with checked integer ceil (`ceil(p95 * urgency_num / urgency_den)`), capped by `max_cu_price_micro` and total priority-fee budget.
   - **isolated/flash-path candidate:** lower-contention endpoint/relay path whose local landing rate passes health tests and account-lock overlap is below threshold; competitive fee cap still applies. "Flash" describes a short-lived route capability, never a free permission to spam or bribe unboundedly.
5. Encode Compute Budget instructions deterministically (unit limit and unit price), verify exact instruction program ID (`ComputeBudget111111111111111111111111111111`), and compare built message bytes against reference encoder vectors. Record `cu_limit`, `cu_price_micro`, and predicted total fee in `inputs` and flows.
6. Recompute on each decision with fresh slot/window IDs; never reuse a fee sample from an expired decision without marking age. If proposed fee exceeds cap, suggest a later path or cheaper lane—do not raise the cap automatically.

## Avoiding clustered and high-traffic lanes

"Creating a lane to traverse freely in the blockchain's main lines" must mean lawful, pre-authorized routing choice among mainline public/validator/relay paths—not bypassing consensus, mempool admission, rate limits, protocol fees, or other validators' rules. Encode `cluster_pressure` and route diversity:

- Measure writable-account lock overlap: how many active competing trades in recent blocks touch the exact pool/vault accounts in this order's lock set. Higher overlap correlates with contention and fee escalation.
- Measure endpoint/provider correlation: two URLs backed by one shared provider/fleet are one failure domain, not two independent lanes. Assign `failure_domain_id` (provider + region + ingress ASN where known) and require independence for redundancy claims.
- Measure region-to-current-leader latency and relay landing stats by time window; "US-East" label does not prove traffic terminates there (BGP paths can hairpin). Record measured RTT and destination endpoint TLS/IP metadata only if privacy policy allows; hash/salt identifiers for shared logs.
- Detect traffic bursts via change-point/hysteresis over slot failure rate, block fullness/compute-unit utilization, p99 tail, 429s, and landing time. Enter `avoid-cluster` stance: choose alternate pre-authorized endpoints/failure domains, reduce concurrency, delay non-urgent path or lower max notional within policy, and record rationale. Do not solve congestion by opening thousands of connections or hammering public RPCs.

## Same-bytes rebroadcast and landing recipe

For Solana transactions within their valid blockhash window, re-sending identical signed bytes preserves signature identity (dedup by signature). Rules:

1. Build once per authorized intent. Verify chain/genesis/cluster, recent blockhash and last-valid-blockheight/slot context, instructions, account addresses, token decimals, fee payer, and compute budget before signing.
2. Keep signing/broadcast behind existing explicit approval/HSM boundary. No auto-sign in MCP or health-monitor loops.
3. Record `tx_sha256` and transaction signature before first broadcast; link all broadcast `flow_id`s to `intent_id` and attempt number.
4. Same-bytes rebroadcast to another selected healthy lane is allowed only when: bytes hash is identical, signature is identical, blockhash remains within validity window, deadline/max attempts budget is not exhausted, and target lane passes hard health checks. Use backoff bounded by slot schedule and explicit deadline, never unbounded retry storm.
5. If changing fee price, instructions, CU limit, recipient, amount, or blockhash, that is **new bytes and a new signature**. Create a new child `intent_id` linked to prior attempt, re-run simulation/intent checks and authorization policy, and prove original transaction did not land (or account for both landing) before live action. On EVM chains, changing fee bytes at same nonce creates a replacement with a different hash—never confuse "same-bytes" with "same nonce."
6. Track each outcome separately: `sent_ack` (RPC accepted), `processed`/`confirmed`/`finalized` commitment observed, block inclusion slot/bank/blockhash, execution status (`err` vs success), and actual parsed balance/fee deltas. RPC `sendTransaction` success proves neither fill nor landing; simulation proves simulated state under its context, not future inclusion or MEV.

## Multi-bank slots and fork-aware flows

Solana Foundation's December 7, 2026 Alpenglow Fast Leader Handover publication explains that a slot can contain more than one candidate block/bank; only one bank can become confirmed, and a skipped slot confirms none. `bank_id` is local to a validator, and `UpdateParent` may not be forwarded by Yellowstone plugins.

Record and query rules:

- Primary observation key for stream reconciliation: `(chain_id, slot, bank_id, connection_or_source_id)` internally, and `(chain_id, slot, blockhash)` across different validator providers. Never use `(slot)` as the unique block key in canonical chain state or flow dedup.
- Buffer candidate bank events separately. Seal a canonical bank for downstream state only on explicit consensus/commitment evidence required by policy (`Confirmed`/finality label defined precisely for the client version). Keep abandoned banks append-only with status `abandoned` and link to replacement via observed parent/blockhash evidence—do not overwrite history.
- `bank_id` values do not carry cross-validator ordering or identity. Two providers reporting different `bank_id` with identical blockhash may describe the same block; reconcile on blockhash and chain context.
- Historical replay uses only observations and commitment transitions whose `recorded_wall_ms` <= historical replay cutoff. This prevents later knowledge that bank A won from contaminating what the strategy knew at tick time (bi-temporal correctness).
- Pin target client version and feature-gate activation before declaring multi-bank mainnet behavior active: the Dec. 7 publication stated fast leader handover ships behind a feature gate for Solana 2.0 (Agave v4.5 / Firedancer v26.12 references) with activation dates movable. Query live target cluster status and record the observed feature/client version in `chain` or flows.
