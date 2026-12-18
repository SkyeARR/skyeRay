A review rejects a `Cargo.toml` that points outward.

| Crate kind | May depend on | May not depend on |
|---|---|---|
| `domain-foundation` | nothing in this workspace | ports, other domains, adapters, bins |
| any other `domain-*` | `domain-foundation`, the ports it calls | adapters, bins |
| `port-*` | `domain-foundation` | domains that are not foundation, adapters, bins |
| `adapter-*` | the port it implements, `domain-foundation` | bins, domain services |
| `bins/*` | the driving ports it calls, the adapters it constructs | nothing further; it contains no rule |

`landlock` is a dependency of `adapter-integrity` only. `domain-safety` cannot name it.
`bins/mission` calls `domain-mission`. That is the process edge, not a domain rule.
`bins/skye` calls `domain-safety::safety_pipeline` on the no-argument desk, and `domain-capital` on `--dry-run` and `--live`. That is the same kind of edge: the binary wires ports. The opt-in runner's risk and safety checks are allow-stubs for one fixed plan id. They are not the compound gate and they are not a trading rule. `--arb` is a separate entry. It calls `domain-execution::tri_leg`, which holds a loss, a single approver, or a notional breach before the software signer. It still does not broadcast.
`adapter-jsonrpc` is the HTTP client that binary calls for `eth_sendRawTransaction`. It implements no port. A domain crate must not name it.


Posture: A domain crate must not depend on an adapter. This file is the review rule. It does not compile a crate and it does not open a socket.
