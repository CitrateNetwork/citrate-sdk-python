"""Typed accessor over the vendored federation contract artifact (DEVX-S0, ADR-0001).

The single source of truth for chain addresses, chainId, endpoints, and the
entitlement tier vocabulary. Do NOT hand-edit ``federation_contract.json`` — it is
synced from ``citrate-federation/contract/federation-contract.json`` via
``python scripts/sync_contract.py``, which is generated from
``citrate-chain/contracts/addresses/40204.json`` + ``citrate-identity``.

The artifact is schema 2: the TOK1B book (``chain.bookKind`` "tok1b"), the live network on chain
id 40204 since 2026-12-11. A contract that is not on TOK1B has no entry (the earlier network's
membership names are ``None``). Read a single address with ``require_address``, which raises
``NotOnThisNetworkError`` for an absent name instead of a ``KeyError`` or a stale address.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, cast

from ..errors import CitrateError, NotOnThisNetworkError

_ARTIFACT = Path(__file__).with_name("federation_contract.json")


@lru_cache(maxsize=1)
def federation_contract() -> dict[str, Any]:
    """Return the full contract artifact as a dict."""
    return cast("dict[str, Any]", json.loads(_ARTIFACT.read_text(encoding="utf-8")))


def chain_id() -> int:
    return int(federation_contract()["chain"]["chainId"])


def genesis_hash() -> str:
    """Block-0 hash of the network the vendored address book is for (TOK1B)."""
    return str(federation_contract()["chain"]["genesisHash"]).lower()


def book_kind() -> str:
    """The kind of the vendored book ("tok1b")."""
    return str(federation_contract()["chain"]["bookKind"])


def rpc_url() -> str:
    return str(federation_contract()["chain"]["rpcUrl"])


def ws_url() -> str:
    return str(federation_contract()["chain"]["wsUrl"])


def aa_stack() -> dict[str, str]:
    """Account stack addresses of the book (TOK1B: EntryPoint, PQAccount, PQAccountFactory, Paymaster)."""
    return dict(federation_contract()["aaStack"])


def contracts() -> dict[str, str]:
    return dict(federation_contract()["contracts"])


def membership() -> dict[str, Any]:
    return dict(federation_contract()["membership"])


_ADDRESS_RE = re.compile(r"0x[0-9a-fA-F]{40}")
_GROUPS = ("contracts", "aaStack", "membership")


def require_address(group: str, name: str) -> str:
    """The book address of ``name`` in ``group`` ("contracts", "aaStack" or "membership").

    Raises ``NotOnThisNetworkError`` when the book has no such contract. Data source: the
    vendored federation artifact (no RPC call).
    """
    if group not in _GROUPS:
        raise CitrateError(f"unknown address group {group!r}; expected one of {', '.join(_GROUPS)}")
    addr = federation_contract()[group].get(name)
    if not isinstance(addr, str) or not _ADDRESS_RE.fullmatch(addr):
        raise NotOnThisNetworkError(
            f"{name} is not on this network (chain {chain_id()}, genesis {genesis_hash()}): "
            "the address book has no such contract, so this call is not available here. "
            "Pass an address explicitly only for a network that has it.",
            {"contract": name, "group": group, "genesisHash": genesis_hash(), "bookKind": book_kind()},
        )
    return addr


def precompiles() -> dict[str, str]:
    return dict(federation_contract()["precompiles"])


def identity() -> dict[str, Any]:
    """OIDC issuer/discovery/jwks/scopes + the entitlement claim URI."""
    return dict(federation_contract()["identity"])


def gateway() -> dict[str, str]:
    return dict(federation_contract()["gateway"])


def entitlement_tiers() -> list[str]:
    return list(federation_contract()["entitlements"]["tiers"])


def kyc_baseline_tier() -> str:
    return str(federation_contract()["entitlements"]["kycBaselineTier"])
