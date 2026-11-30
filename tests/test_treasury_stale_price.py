"""X21 / oracle v2 ADR (fed#745) section 5, consumer C9: the credit price read
fails closed on a stale or unset oracle price.

``BulkComputeGateway.currentCreditPriceUsd()`` returns
``oracle.computePriceUsdCents() * 10_000`` with no staleness check (ADR
section 5 v1 finding, consumer C5). ``get_credit_price_usd`` must therefore
check the compute track of the gateway's oracle itself: refuse when no
committee round ever set it (``lastComputeUpdateBlock() == 0``) and when its
block is older than the staleness bound (default 900 s, owner 2026-11-30; a
time bound, never v1's block-counted ``isPriceStale()``).
"""

from __future__ import annotations

import time
from typing import Any

import pytest

from citrate_sdk.abi import keccak256
from citrate_sdk.errors import CitrateError, PriceUnavailableError
from citrate_sdk.treasury import TreasuryManager

GATEWAY = "0x" + "bb" * 20
ORACLE = "0x" + "dd" * 20
UPDATE_BLOCK = 1_000
PRICE_USD6 = 130_000


def _sel(sig: str) -> str:
    return keccak256(sig.encode())[:4].hex()


def _word(v: int) -> str:
    return "0x" + v.to_bytes(32, "big").hex()


class FakeChain:
    """Answers the gateway, oracle and block reads; counts price reads."""

    def __init__(
        self,
        age: int | None = 30,
        update_block: int | None = UPDATE_BLOCK,
    ) -> None:
        self.update_block = update_block  # None: the view reverts
        self.timestamp = None if age is None else int(time.time()) - age
        self.price_reads = 0

    def __call__(self, method: str, params: list[Any]) -> Any:
        if method == "eth_call":
            to = params[0]["to"].lower()
            sel = params[0]["data"][2:10]
            if to == GATEWAY and sel == _sel("oracle()"):
                return "0x" + "00" * 12 + ORACLE[2:]
            if to == GATEWAY and sel == _sel("currentCreditPriceUsd()"):
                self.price_reads += 1
                return _word(PRICE_USD6)
            if to == ORACLE and sel == _sel("lastComputeUpdateBlock()"):
                if self.update_block is None:
                    raise RuntimeError("execution reverted")
                return _word(self.update_block)
            raise RuntimeError(f"unexpected eth_call {to} {sel}")
        if method == "eth_getBlockByNumber":
            if self.timestamp is None or int(params[0], 16) != UPDATE_BLOCK:
                return None
            return {"number": params[0], "timestamp": hex(self.timestamp)}
        raise RuntimeError(f"unexpected rpc {method}")


def _mgr(chain: FakeChain, **kw: Any) -> TreasuryManager:
    return TreasuryManager(
        rpc_call=chain,
        contract_addresses={"bulkComputeGateway": GATEWAY},
        **kw,
    )


def _refused(chain: FakeChain, **kw: Any) -> None:
    with pytest.raises(CitrateError, match="price unavailable"):
        _mgr(chain, **kw).get_credit_price_usd()
    assert chain.price_reads == 0, "the price must not be read"


def test_refusal_is_a_price_unavailable_error() -> None:
    chain = FakeChain(age=2_000)
    with pytest.raises(PriceUnavailableError):
        _mgr(chain).get_credit_price_usd()


def test_fresh_price_is_returned() -> None:
    chain = FakeChain(age=60)
    assert _mgr(chain).get_credit_price_usd() == PRICE_USD6
    assert chain.price_reads == 1


def test_stale_compute_track_refuses() -> None:
    _refused(FakeChain(age=2_000))


def test_unset_compute_track_refuses() -> None:
    _refused(FakeChain(update_block=0))


def test_unreadable_freshness_refuses() -> None:
    _refused(FakeChain(update_block=None))
    _refused(FakeChain(age=None))


def test_default_bound_is_900_and_configured_bound_is_used() -> None:
    _refused(FakeChain(age=1_000))
    assert _mgr(FakeChain(age=1_000), oracle_staleness_seconds=1_200).get_credit_price_usd() == PRICE_USD6
    _refused(FakeChain(age=200), oracle_staleness_seconds=120)


@pytest.mark.parametrize("bad", [0, -5])
def test_non_positive_bound_is_refused(bad: int) -> None:
    with pytest.raises(CitrateError, match="oracle_staleness_seconds"):
        _mgr(FakeChain(), oracle_staleness_seconds=bad)
