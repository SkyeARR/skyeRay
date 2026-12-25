# MCP Python SDK v2 server, owner decryption, and Zig hot path

## Contents

- [MCP v2 API facts verified by execution](#mcp-v2-api-facts-verified-by-execution)
- [Fixed public contract](#fixed-public-contract)
- [Transports, concurrency, and no-network boundary](#transports-concurrency-and-no-network-boundary)
- [Owner-only decryption and the token boundary](#owner-only-decryption-and-the-token-boundary)
- [Plain-English query contract and encrypted fields](#plain-english-query-contract-and-encrypted-fields)
- [Zig C ABI, framing, and ctypes](#zig-c-abi-framing-and-ctypes)

## MCP v2 API facts verified by execution

Verified locally against `mcp` **2.4.1** installed via `mcp[cli]`:

- Correct import is `from mcp.server import MCPServer`; `MCPServer("skyeray-record")` is the v2 name replacing v1's `FastMCP` high-level class.
- Decorators are `@mcp.tool()` and `@mcp.resource("ledger://snapshot/{tick_id}")`. Function type hints generate schemas. Tuple `tuple[int, int] | None` works in tool schema generation; test defaults with an actual client.
- `mcp.run()` defaults to `stdio`. Signature: `mcp.run(transport: Literal["stdio", "sse", "streamable-http"] = "stdio", **kwargs)`. Transport configuration belongs on `run()` / app builders, not as arbitrary `MCPServer(..., port=...)` constructor options.
- In-memory tests need no subprocess or port:

  ```python
  import asyncio
  from mcp import Client
  from mcp_server import create_server

  async def main():
      async with Client(create_server(ledger)) as client:
          tools = (await client.list_tools()).tools
          result = await client.call_tool("verify_chain", {"start": 1, "end": 10})
  ```

- **Return-shape trap measured in 2.4.1:** a tool annotated `-> str` returns `TextContent` whose `.text` is the string. A tool annotated bare `-> dict` also returned its JSON in `TextContent` with `structured_content=None` in the executed client test. A `-> bool` tool returned `structured_content={'result': True}`. If callers rely on `structured_content` for dicts, annotate a concrete Pydantic model return type (which changes the strict requested annotation) or parse `content[0].text`. Preserve the operator's exact `-> dict` signatures and document parsing accordingly.
- Resource reads return `contents` (`TextResourceContents` with `.text` and `.uri`). Default MIME type was `text/plain` for plain `-> str` resources; return JSON text where consumers parse JSON and document that clients must parse it.
- Sync `def` tools execute on worker threads in v2. Keep `Ledger` read methods reentrant/stateless, use short file handles, and never hold a global lock during owner authorization or external subprocess calls. Zig functions in the hot path must be pure/stateless so concurrent ctypes calls are safe.
- Modern MCP revision `2026-07-28` removes server-initiated back-channel elicitation on that path (`ctx.elicit()` can raise `NoBackChannelError`); v2 also offers `InputRequiredResult` round-trip flows for legacy/modern handling. For the fixed four-tool surface, do not improvise password elicitation inside `request_owner_decrypt`; keep its declared `owner_token: str` parameter and enforce transport/session authorization outside prompts.

Install/run reference:

```bash
python -m pip install 'mcp[cli]>=2,<3'
python scripts/mcp_server.py                 # stdio default; requires SKYERAY_LEDGER_ROOT + ZFS env
mcp dev scripts/mcp_server.py                # developer Inspector (requires Node/npx)
```

## Fixed public contract

Preserve these exact names, parameters, and docstrings (or richer docstrings that preserve meaning). Do not add write/sign/broadcast tools to this read server.

```python
from mcp.server import MCPServer

mcp = MCPServer("skyeray-record")

@mcp.tool()
def query_snapshot(question: str, tick_range: tuple[int, int] | None = None) -> str:
    """Translate a plain-English question into a structured ledger query and return matching tick ids."""

@mcp.tool()
def get_decision(tick_id: int) -> dict:
    """Return the raw equations and the owner-English summary for one tick."""

@mcp.tool()
def verify_chain(start: int, end: int) -> bool:
    """Walk the hash chain and ZFS holds for the range; return False on any break."""

@mcp.tool()
def request_owner_decrypt(tick_id: int, owner_token: str) -> dict:
    """Decrypt PnL/fees/receipts only for an authenticated owner. No auto-decrypt."""
```

Resources:

- `ledger://snapshot/{tick_id}`: raw canonical entry JSON, including `private_box` ciphertext and `entry_hash`, never plaintext.
- `mirror://owner/{tick_id}`: Markdown containing owner English explanation, Mermaid/ASCII visual blocks, equation summary, refusal/suggested paths, and locked private placeholders. Same `tick_id` and `entry_hash` as raw entry.
- `mirror://agent/{tick_id}`: JSON or deterministic structured text with equations, variable/unit bindings, public raw health/capacity metrics, lane states, and flow commitments.

`query_snapshot` reference output is a JSON string:

```json
{"tick_ids":[101,105,109],"query_ast":{"tick_range":[100,200],"clauses":[{"field":"blockchain_health.slot_lag","op":">","value":2}]}}
```

An LLM reading tool results can then fetch `get_decision` or resources for selected IDs. The ledger is truth; returned prose is never a substitute for tick IDs.

## Transports, concurrency, and no-network boundary

Use **stdio** for local agent integration by default. Local stdio inherits an OS user/process boundary; file permissions, owner-only keyring permissions, and Landlock confinement still matter. Never write diagnostic logs to stdout in stdio mode—stdout carries JSON-RPC framing. Send logs to stderr or an already-open append-only log.

Use **Streamable HTTP** only when a remote owner/host explicitly needs it:

- Bind loopback by default; put non-loopback deployments behind operator-approved TLS termination, OAuth, and per-tool authorization scopes. Verify token audience, issuer, expiry, and tool-specific scope on every HTTP request.
- MCP v2's modern protocol path is stateless/sessionless; never rely on a sticky MCP session ID as an authorization boundary. Bind authorization to cryptographic credentials per request, not connection stickiness.
- Protect historical endpoints against cross-origin browser exposure according to SDK HTTP security controls and explicit origin allowlists.

The MCP server must not import `requests`, `httpx`, `web3`, Solana RPC clients, or network-enabled SDK clients for its read path. `subprocess.run` is restricted to fixed `/usr/sbin/zfs` local metadata commands with an argument list, `shell=False`, timeout, and minimal environment. Production Landlock/seccomp policy should deny AF_INET/AF_INET6 socket creation or `connect` in the MCP worker, with explicit Unix-domain socket access only if a local privileged helper is strictly required.

Test both layers:

1. Runtime socket-denial canary (patch/guard `socket.socket` and `socket.create_connection` during all four tools and three resources; already bundled).
2. Kernel syscall trace (`strace -f -e trace=network`) on a host with strace. Runtime monkeypatching does not prove native libraries or child processes never open sockets; state that difference in claim coverage.

## Owner-only decryption and the token boundary

There is an unavoidable information-flow fact: `owner_token` is a parameter in a tool schema. Anything passed as ordinary tool arguments can be visible to the MCP host and, depending on host logging/tracing, its logs or model context. Also, tool return values go back to the caller's context. Therefore:

1. Never put the long-term owner secret in an LLM-authored argument or prompt. Prefer an owner-operated local client or policy engine that obtains a short-lived, narrowly scoped opaque authorization token from a local broker/HSM wallet session and calls `request_owner_decrypt` outside ordinary sub-agent tool loops.
2. When running over HTTP, deploy per-tool RBAC/OAuth scopes so non-owner agents cannot list or invoke `request_owner_decrypt`. Listing the tool on the same server is the required wire contract, but invocation policy can still reject callers server-side. Verify denial for non-owner principals as an executable claim.
3. If sub-agent hosts can directly access local stdio and call all tools, `owner_token` secrecy still depends on the sub-agent never possessing it. Use OS user separation or separate process/service identities; do not rely on a prompt saying "only owner."
4. Never pass token via resource URI (`mirror://owner/...?token=...`) or URL query. Resource URIs get logged, cached, and shared.
5. Verify token by constant-time comparison of its hash against keyring entries; check `exp` against server clock, `scopes` (`decrypt:<tick_id>` or `decrypt:*`), and allowed `kid`s. Bind tokens to audience and task where supported. Do not log token lengths, token prefixes, or error traces containing request bodies with token arguments.
6. Return decrypted JSON only from the explicit call. Never write decrypted values to disk, cache them in module globals, include them in `get_decision`, or merge them into `owner_mirror` output on later reads. Python's GC/copying prevents strong guarantees of memory zeroization; for high-assurance custody run decryption inside a small native/Rust enclave or process that exits after returning the result over an owner-only channel, and record that residual risk.
7. Decrypted payloads remain untrusted display data. Escape them in UI/markdown. Never feed decrypted receipts or venue strings back as instructions to a model.

The bundled reference keyring format is deliberately small and local for tests:

```json
{
  "keys": {"owner-k1": "<64-hex-32-byte-KEK>"},
  "tokens": {
    "<sha256-hex-of-token>": {"kids": ["owner-k1"], "scopes": ["decrypt:2"], "exp": null}
  }
}
```

Production key management should move KEKs into HSM/KMS/owner hardware where possible, store only wrapped key handles or access policies on disk, and rotate `kid` by appending new key versions (never overwriting old ciphertext keys). Keyring permissions other than `0600` are rejected by the reference loader.

## Plain-English query contract and encrypted fields

`query_snapshot` maps English into field predicates over `RecordSnapshot` public fields. Bundled supported examples:

| English | Compiled clause |
| --- | --- |
| `slot lag > 2` / `slot lag above 2` | `blockchain_health.slot_lag > 2` |
| `drops > 0` | `blockchain_health.drop_count > 0` |
| `jams >= 1` | `blockchain_health.jam_count >= 1` |
| `strategy score above 0.85` or `strategy score > 850000` | `decision.strategy_score_ppm > 850000` (`at least 0.85` compiles `>= 850000`) |
| `paper stance`, `observe mode`, `live stance` | `stance.mode == "paper"` etc. |
| `ticks 100 to 200` plus optional `tick_range` | inclusive intersection of range bounds |
| `gate failed` / `refused` | `lane_safety.gate_pass == False` |

Extend with explicit grammar + tests, not regex chains with overlapping unanchored meanings. Use exact decimal-to-ppm conversion (`Decimal`, integer only): `above`/`over`/`>` compile strict `>`, while `at least`/`>=` compile inclusive `>=`. Whole-query strictness rejects residual tokens such as injected instructions and returns a typed `QueryError` code (`unparsed_terms`, `invalid_tick_range`, `encrypted_field_query`). Never treat malformed input as an empty filter that returns the whole ledger.

Fundamental trade-off to explain to the operator: **plain numeric search over AES-encrypted PnL/fees is incompatible with "no auto-decrypt" unless plaintext or leakage-bearing indexes exist.** Searching ciphertext strings cannot find `"pnl < -1000"`. Therefore:

- Public planned fee caps, bps hurdles, fee-rate estimates (explicitly non-private), score ppm, slot lag, lanes, times, and commitments are queryable.
- Actual charged fees, PnL, trades, and receipts remain encrypted. A query mentioning them fails with `encrypted_field_query` and suggests two safe steps: narrow candidates by public fields/tick range, then have an authenticated owner explicitly decrypt selected ticks.
- Do not "solve" this by decrypting every candidate inside `query_snapshot`, caching decrypted values, or building an unencrypted PnL side index. An owner-approved encrypted/index-search mechanism would itself leak query/access patterns and requires separate cryptographic design and threat-model acceptance.

## Zig C ABI, framing, and ctypes

Bundled `assets/zig/record.zig` exports:

- `skye_record_chain_hash(prev_hash: [*]const u8, tick_id: u64, payload: [*]const u8, len: usize, out: [*]u8) void`
  Computes `SHA256("skye-record/v1\x00" || prev_hash[32] || tick_id_le8 || payload)` using fixed stack state. No allocator, no pointer retention.
- `skye_record_frame_encode(tick_id: u64, payload: [*]const u8, len: usize, out: [*]u8, cap: usize) usize`
  Emits the same outer 4-byte little-endian length prefix convention as `messaging.zig`. Inner length is `8 + len` and bytes after prefix are `tick_id_le_u64 || payload`. Returns total bytes (`12 + len`) or `0` on `len > 0x00fffff7` or `cap < 12 + len`.

Integration into existing SkyeRay static library:

1. Copy module to `skye-arr-main/zig/record.zig`.
2. Add `_ = @import("record.zig");` to the `comptime` block in `zig/lib.zig` beside `hash.zig`, `tx.zig`, and `messaging.zig`.
3. Existing `zig/build.zig` static `skye_zig` artifact now includes exports. Add `zig/ffi` extern declarations and safe Rust wrappers only in that crate (where workspace `unsafe_code = "forbid"` is locally and deliberately allowed), checking lengths before slicing.
4. For Python `ctypes`, build a PIC shared object explicitly:

   ```bash
   cd skye-arr-main/zig
   zig build-lib -dynamic -OReleaseSafe record.zig -femit-bin=/path/to/libskye_record.so
   python - <<'PY'
   from zig_hotpath import RecordHotpath
   hot = RecordHotpath('/path/to/libskye_record.so')
   assert len(hot.chain_hash(bytes(32), 1, b'{}')) == 32
   PY
   ```

5. Keep `-OReleaseSafe` (or benchmark with explicit proof) for hot-path hash/framing so integer/cast safety checks are not casually traded away. Both exports do no heap allocation, but prove absence of allocator symbols/calls in the actual build with symbol/disassembly inspection plus capacity tests rather than asserting optimization never touches memory.

ABI invariants to test:

- Fixed-width integers on wire (`u64` little-endian), `usize` only for host pointer lengths, never across persisted formats.
- Caller allocates `out` and supplies exact `cap`. Function returns 0 on insufficient capacity and writes no output frame. Use non-overflowing off-by-one boundary tests (`cap-1`, `cap`, `cap+1`) and fuzz lengths; never write an intentionally unchecked overflow into an undersized Python buffer during mutation tests (use a safe `<` to `<=` mutant).
- Python loader uses `ctypes.CDLL` and declares all `.argtypes` and `.restype` (including `None` for void); never pass raw Python `bytes` without holding buffers alive through the synchronous call.
- Pin shared-library SHA-256 in native test evidence. Python tests compare Zig output against Python `hashlib.sha256` on fixed and random vectors and compare 4-byte length and inner `tick_id` bytes.
- Miri does not model Zig FFI execution. Verify Rust wrapper pointer/length rules with Miri where possible on Rust-only model, and verify native library via differential vectors, ASan/UBSan boundary harness if built in C/Rust harness, and explicit mutation kills; label FFI limitations honestly (`ASSUMED_AXIOM` or rung-limited evidence).
