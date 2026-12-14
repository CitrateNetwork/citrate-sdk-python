"""Shared fixtures.

``book_with_wallet``: the vendored book is the TOK1B book, which has no CitrateWalletFactory and
no CitrateWallet, so the wallet-address helpers refuse with their book defaults
(tests/test_tok1b_network.py). Tests that pin the mechanics of those helpers when the book DOES
name the contracts (transport gate, chain id, genesis, code and prediction checks) run against a
copy of the book extended with the earlier network's two addresses. Test-only: nothing in the
package reads this.
"""
from __future__ import annotations

import copy
from typing import Any

import pytest

from citrate_sdk._generated import contract

R1007_WALLET_FACTORY = "0x6ee3b59099c9c812cdf1c9e7e6ff166b2558434c"
R1007_WALLET_IMPLEMENTATION = "0x2d742b98d867fc7363f530dd6d756622e4eb768d"


@pytest.fixture
def book_with_wallet(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    doc = copy.deepcopy(contract.federation_contract())
    doc["aaStack"]["CitrateWalletFactory"] = R1007_WALLET_FACTORY
    doc["aaStack"]["CitrateWallet"] = R1007_WALLET_IMPLEMENTATION
    monkeypatch.setattr(contract, "federation_contract", lambda: doc)
    return doc
