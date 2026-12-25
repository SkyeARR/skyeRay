"""MCP Python SDK v2 read server for a local SkyeRay Record Domain ledger.

Historical tools/resources perform local filesystem and local ZFS checks only.
Run with: python scripts/mcp_server.py   (stdio is the default transport).
"""
from __future__ import annotations

import json
import os
from mcp.server import MCPServer

from ledger_core import Ledger

mcp = MCPServer("skyeray-record")
_ledger: Ledger | None = None


def get_ledger() -> Ledger:
    global _ledger
    if _ledger is None:
        root = os.environ.get("SKYERAY_LEDGER_ROOT")
        if not root:
            raise RuntimeError("SKYERAY_LEDGER_ROOT is required")
        allow_non_zfs = os.environ.get("SKYERAY_ALLOW_NON_ZFS_FOR_TESTS") == "1"
        dataset = os.environ.get("SKYERAY_ZFS_DATASET") or None
        if not dataset and not allow_non_zfs:
            raise RuntimeError("SKYERAY_ZFS_DATASET is required outside explicit test mode")
        _ledger = Ledger(
            root,
            zfs_dataset=dataset,
            keyring_path=os.environ.get("SKYERAY_OWNER_KEYRING") or None,
            allow_non_zfs_for_tests=allow_non_zfs,
        )
    return _ledger


def create_server(ledger: Ledger) -> MCPServer:
    """Build an isolated server instance for embedding or in-memory tests."""
    server = MCPServer("skyeray-record")

    @server.tool()
    def query_snapshot(question: str, tick_range: tuple[int, int] | None = None) -> str:
        """Translate a plain-English question into a structured ledger query and return matching tick ids."""
        return json.dumps(ledger.query_snapshot(question, tick_range), sort_keys=True)

    @server.tool()
    def get_decision(tick_id: int) -> dict:
        """Return the raw equations and the owner-English summary for one tick."""
        return ledger.get_decision(tick_id)

    @server.tool()
    def verify_chain(start: int, end: int) -> bool:
        """Walk the hash chain and ZFS holds for the range; return False on any break."""
        return ledger.verify_chain(start, end)

    @server.tool()
    def request_owner_decrypt(tick_id: int, owner_token: str) -> dict:
        """Decrypt PnL/fees/receipts only for an authenticated owner. No auto-decrypt."""
        return ledger.request_owner_decrypt(tick_id, owner_token)

    @server.resource("ledger://snapshot/{tick_id}")
    def ledger_snapshot(tick_id: int) -> str:
        """Raw canonical JSON entry, including ciphertext commitment but never plaintext."""
        return json.dumps(ledger._entry(tick_id), sort_keys=True, separators=(",", ":"))

    @server.resource("mirror://owner/{tick_id}")
    def mirror_owner(tick_id: int) -> str:
        """Owner English + visual blocks; private economics stay locked without an explicit decrypt call."""
        return ledger.owner_mirror(tick_id)

    @server.resource("mirror://agent/{tick_id}")
    def mirror_agent(tick_id: int) -> str:
        """Equations and raw public metrics for agent inspection."""
        return ledger.agent_mirror(tick_id)

    return server


# Keep the exact module-level tools for `mcp dev scripts/mcp_server.py` / direct import.
@mcp.tool()
def query_snapshot(question: str, tick_range: tuple[int, int] | None = None) -> str:
    """Translate a plain-English question into a structured ledger query and return matching tick ids."""
    return json.dumps(get_ledger().query_snapshot(question, tick_range), sort_keys=True)


@mcp.tool()
def get_decision(tick_id: int) -> dict:
    """Return the raw equations and the owner-English summary for one tick."""
    return get_ledger().get_decision(tick_id)


@mcp.tool()
def verify_chain(start: int, end: int) -> bool:
    """Walk the hash chain and ZFS holds for the range; return False on any break."""
    return get_ledger().verify_chain(start, end)


@mcp.tool()
def request_owner_decrypt(tick_id: int, owner_token: str) -> dict:
    """Decrypt PnL/fees/receipts only for an authenticated owner. No auto-decrypt."""
    return get_ledger().request_owner_decrypt(tick_id, owner_token)


@mcp.resource("ledger://snapshot/{tick_id}")
def ledger_snapshot(tick_id: int) -> str:
    """Raw JSON entry."""
    return json.dumps(get_ledger()._entry(tick_id), sort_keys=True, separators=(",", ":"))


@mcp.resource("mirror://owner/{tick_id}")
def mirror_owner(tick_id: int) -> str:
    """English + visual blocks, with private economics locked until explicit owner decrypt."""
    return get_ledger().owner_mirror(tick_id)


@mcp.resource("mirror://agent/{tick_id}")
def mirror_agent(tick_id: int) -> str:
    """Equations and raw metrics."""
    return get_ledger().agent_mirror(tick_id)


if __name__ == "__main__":
    transport = os.environ.get("SKYERAY_MCP_TRANSPORT", "stdio")
    if transport not in ("stdio", "streamable-http"):
        raise SystemExit("SKYERAY_MCP_TRANSPORT must be stdio or streamable-http")
    # For non-loopback HTTP, terminate TLS/authenticate in an operator-approved reverse proxy;
    # never place owner tokens in URLs or rely on network location as authentication.
    mcp.run(transport=transport)
