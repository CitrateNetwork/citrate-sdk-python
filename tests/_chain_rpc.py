"""RPC fixtures for direct sends on the explicitly pinned legacy network.

PBA-L6b-042 made every manager write assert ``eth_chainId`` before sending, and the r1006
genesis guard reads block 0 too (r1005 and r1006 share chain id 40204), so write-path mocks
must answer both. TOK1B rejects direct sends, covered in test_tok1b_clients.
"""
from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

from citrate_sdk._generated import contract as _contract

LEGACY_GENESIS = "0xcf68634502b4fca1e977ac8dd35aa006bb40c04208d5cd55f1c2b508bba96631"


def node_answer(method: str) -> Any:
    """The legacy network's answer for the identity RPCs, or ``None`` for anything else."""
    if method == "eth_chainId":
        return hex(_contract.chain_id())
    if method == "eth_getBlockByNumber":
        return {"number": "0x0", "hash": LEGACY_GENESIS}
    return None


def chain_rpc(result: Any) -> MagicMock:
    return MagicMock(side_effect=lambda method, params: node_answer(method) or result)
