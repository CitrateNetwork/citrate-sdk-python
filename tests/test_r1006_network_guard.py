"""Address book + genesis guard (file name kept from the r1006 version).

The vendored book is the TOK1B book since 2026-12-11; r1007, like r1006 and r1005 before it, is
now another network on the same chain id and is refused. The constant ``R1007`` below is kept as
the name of "the book genesis" and holds the TOK1B hash; tests/test_tok1b_network.py covers the
TOK1B names and the refusals for contracts that are not on it.

Earlier header (r1007):

r1005, r1006 and r1007 share chain id 40204, so the SPY-B-005 / PBA-L6b-042 chain-id pins cannot
tell them apart. The vendored artifact is the r1007 root book (citrate-chain
``contracts/addresses/40204.json`` via citrate-federation gen-contract) and carries the r1007
block-0 hash (``R1007_GENESIS`` in citrate-chain core/consensus/src/hardening.rs). Every write
path and the on-chain wallet verification read block 0 first and refuse another network,
including r1006, which the book just left.
"""
from __future__ import annotations

import json
from typing import Any
from unittest import mock

import pytest
import requests

from citrate_sdk import CitrateClient
from citrate_sdk._generated import contract
from citrate_sdk.compute import ComputeManager
from citrate_sdk.errors import CitrateError, ConfigurationError, WrongNetworkError
from citrate_sdk.identity import wallet
from citrate_sdk.learning import StakingManager

R1007 = "0xe369690404ecbcaeeeca7e9706ee0398e25c8d35e49c9752ff3fa94fdcdff82e"  # the book genesis (TOK1B)
R1007_RETIRED = "0xcf68634502b4fca1e977ac8dd35aa006bb40c04208d5cd55f1c2b508bba96631"
R1006 = "0xa3651a272fe411948cbb4cf7cca4cee44be4248d32ab4376cea7636821c6cdd4"
R1005 = "0x1dcfc4909dd9fdcb0f03c823d627e4b2032cc86bef5fc4561030d6c64b9775f1"
KEY = "0x" + "11" * 32
ACCT = "0x" + "01" * 20
ADDRS = dict.fromkeys(("computePool", "disputeResolution"), "0x" + "02" * 20)


# ── the vendored book ────────────────────────────────────────────────────────

def test_artifact_carries_the_tok1b_genesis() -> None:
    assert contract.genesis_hash() == R1007
    assert contract.genesis_hash() != R1007_RETIRED


def test_book_has_no_r1007_contracts() -> None:
    aa = contract.aa_stack()
    assert "CitrateWalletFactory" not in aa
    assert "CitratePaymaster" not in aa
    assert "ComputeMarketplace" not in contract.contracts()
    blob = json.dumps(contract.federation_contract()).lower()
    for dead in ("0x6ee3b590", "0x5a1e2d73", "0x2fec2ac1"):
        assert dead not in blob, dead


def test_book_drops_retired_contracts_and_the_r1007_post_genesis_ones() -> None:
    names = contract.contracts()
    for gone in ("LiquidStakingPool", "CitAgentTimelock", "TenantHierarchy", "DefensePrimeComplianceRegistry"):
        assert gone not in names
    assert "0x92f2bc7e" not in json.dumps(contract.federation_contract()).lower()


def test_no_r1006_post_genesis_address_leaks() -> None:
    blob = json.dumps(contract.federation_contract()).lower()
    for dead in ("0xe1c16749", "0xb0772491", "0x82224833", "0xf2359912", "0x5924d1d3"):
        assert dead not in blob, dead


def test_staking_manager_says_liquid_staking_is_not_in_current_book() -> None:
    with pytest.raises(ConfigurationError, match="not in the current address book"):
        StakingManager(_manager_rpc(R1007)[0], default_account=ACCT).deposit("1")


def test_no_r1005_address_leaks() -> None:
    blob = json.dumps(contract.federation_contract()).lower()
    for dead in ("0x9ac05ad6", "0x804a8021", "0xf8ad11f6", "0xa93f7f68", "0x73270e98", "0xa96a891b"):
        assert dead not in blob, dead


# ── CitrateClient ────────────────────────────────────────────────────────────

def _client(genesis: Any, **kw: Any) -> tuple[CitrateClient, list[str]]:
    c = CitrateClient("http://127.0.0.1:8545", private_key=KEY, **kw)
    methods: list[str] = []

    def rpc(method: str, params: Any = None) -> Any:
        methods.append(method)
        if method == "eth_getBlockByNumber":
            if isinstance(genesis, Exception):
                raise genesis
            return None if genesis is None else {"number": "0x0", "hash": genesis}
        if method == "eth_chainId":
            return hex(40204)
        if method == "eth_getTransactionCount":
            return "0x0"
        return "0x" + "ab" * 32

    c._rpc_call = rpc  # type: ignore[method-assign]
    return c, methods


def test_client_refuses_an_r1006_node_naming_both_hashes() -> None:
    c, _ = _client(R1006)
    with pytest.raises(WrongNetworkError) as e:
        c.verify_network()
    assert R1006 in str(e.value) and R1007 in str(e.value)
    assert e.value.error_code == "WRONG_NETWORK"
    assert isinstance(e.value, CitrateError)


def test_client_accepts_r1007_in_any_case_and_checks_once() -> None:
    c, methods = _client(R1007.upper().replace("0X", "0x"))
    c.verify_network()
    c.verify_network()
    assert methods.count("eth_getBlockByNumber") == 1


@pytest.mark.parametrize("genesis", [None, "", CitrateError("Network error: down")])
def test_client_fails_closed_without_block_0(genesis: Any) -> None:
    c, _ = _client(genesis)
    with pytest.raises(WrongNetworkError):
        c.verify_network()


def test_client_failure_is_not_cached() -> None:
    c, methods = _client(R1006)
    for _ in range(2):
        with pytest.raises(WrongNetworkError):
            c.verify_network()
    assert methods.count("eth_getBlockByNumber") == 2


def test_client_send_refuses_before_signing_on_another_network() -> None:
    c, methods = _client(R1006)
    with pytest.raises(WrongNetworkError):
        c._send_transaction("0x" + "00" * 19 + "01", {"x": 1})
    assert "eth_sendRawTransaction" not in methods


def test_client_send_goes_through_on_r1007() -> None:
    c, methods = _client(R1007_RETIRED, expected_genesis_hash=R1007_RETIRED)
    c._send_transaction("0x" + "00" * 19 + "01", {"x": 1})
    assert "eth_sendRawTransaction" in methods


def test_client_override_and_opt_out() -> None:
    off, methods = _client(R1006, expected_genesis_hash=None)
    off.verify_network()
    assert "eth_getBlockByNumber" not in methods
    pinned, _ = _client(R1006, expected_genesis_hash=R1006)
    pinned.verify_network()
    dev, dev_methods = _client(R1006, chain_id=31337)
    dev.verify_network()
    assert "eth_getBlockByNumber" not in dev_methods
    with pytest.raises(CitrateError, match="expected_genesis_hash"):
        CitrateClient("http://127.0.0.1:8545", expected_genesis_hash="0x12")


# ── node-signed manager writes (pinned_send) ─────────────────────────────────

def _manager_rpc(genesis: str) -> tuple[Any, list[str]]:
    methods: list[str] = []

    def rpc(method: str, params: Any) -> Any:
        methods.append(method)
        if method == "eth_chainId":
            return hex(40204)
        if method == "eth_getBlockByNumber":
            return {"hash": genesis}
        return "0xhash"

    return rpc, methods


def test_manager_write_refuses_an_r1006_node_before_sending() -> None:
    rpc, methods = _manager_rpc(R1006)
    with pytest.raises(WrongNetworkError):
        ComputeManager(rpc, default_account=ACCT, contract_addresses=ADDRS).heartbeat()
    assert "eth_sendTransaction" not in methods


def test_manager_write_sends_on_r1007_and_checks_once() -> None:
    rpc, methods = _manager_rpc(R1007_RETIRED)
    mgr = ComputeManager(rpc, default_account=ACCT, contract_addresses=ADDRS, expected_genesis_hash=R1007_RETIRED)
    mgr.heartbeat()
    mgr.heartbeat()
    assert methods.count("eth_getBlockByNumber") == 1 and methods.count("eth_sendTransaction") == 2


def _switching_manager_rpc(answers: list[Any]) -> tuple[Any, list[str]]:
    """A node whose block 0 answers come from ``answers`` in turn (an Exception is raised)."""
    methods: list[str] = []

    def rpc(method: str, params: Any) -> Any:
        methods.append(method)
        if method == "eth_chainId":
            return hex(40204)
        if method == "eth_getBlockByNumber":
            a = answers[min(methods.count("eth_getBlockByNumber"), len(answers)) - 1]
            if isinstance(a, Exception):
                raise a
            return {"hash": a}
        return "0xhash"

    return rpc, methods


def test_manager_failure_is_not_cached() -> None:
    """A failed genesis check must not mark the manager verified: a second write refuses too."""
    rpc, methods = _manager_rpc(R1006)
    mgr = ComputeManager(rpc, default_account=ACCT, contract_addresses=ADDRS)
    for _ in range(2):
        with pytest.raises(WrongNetworkError):
            mgr.heartbeat()
    assert "eth_sendTransaction" not in methods
    assert methods.count("eth_getBlockByNumber") == 2
    assert mgr._chain_verified is False


def test_manager_rechecks_after_a_failure_and_then_caches_success() -> None:
    rpc, methods = _switching_manager_rpc([R1006, R1007_RETIRED])
    mgr = ComputeManager(rpc, default_account=ACCT, contract_addresses=ADDRS, expected_genesis_hash=R1007_RETIRED)
    with pytest.raises(WrongNetworkError):
        mgr.heartbeat()
    assert "eth_sendTransaction" not in methods
    mgr.heartbeat()
    mgr.heartbeat()
    assert methods.count("eth_getBlockByNumber") == 2
    assert methods.count("eth_sendTransaction") == 2


@pytest.mark.parametrize("answer", [CitrateError("Network error: down"), None, ""])
def test_manager_fails_closed_when_block_0_is_unreadable(answer: Any) -> None:
    rpc, methods = _switching_manager_rpc([answer])
    mgr = ComputeManager(rpc, default_account=ACCT, contract_addresses=ADDRS)
    for _ in range(2):
        with pytest.raises(WrongNetworkError):
            mgr.heartbeat()
    assert "eth_sendTransaction" not in methods


def test_manager_override_and_opt_out() -> None:
    rpc, methods = _manager_rpc(R1006)
    with pytest.raises(WrongNetworkError, match="explicit genesis"):
        ComputeManager(rpc, default_account=ACCT, contract_addresses=ADDRS, expected_genesis_hash=None).heartbeat()
    assert "eth_getBlockByNumber" not in methods
    rpc2, _ = _manager_rpc(R1006)
    ComputeManager(rpc2, default_account=ACCT, contract_addresses=ADDRS, expected_genesis_hash=R1006).heartbeat()


# ── verify_wallet_address_on_chain ───────────────────────────────────────────

UID = "0x" + "42" * 32


def _wallet_post(genesis: str) -> Any:
    local = wallet.predict_wallet_address(UID)

    def fake_post(url: str, data: str | None = None, headers: Any = None, timeout: Any = None) -> requests.Response:
        body = json.loads(data or "{}")
        m = body["method"]
        result: Any = {
            "eth_chainId": hex(40204),
            "eth_getBlockByNumber": {"hash": genesis},
            "eth_getCode": "0x6080",
            "eth_call": "0x" + "00" * 12 + local[2:].lower(),
        }[m]
        r = requests.Response()
        r.status_code = 200
        r._content = json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": result}).encode()
        return r

    return fake_post


@pytest.mark.usefixtures("book_with_wallet")
def test_wallet_verify_refuses_an_r1006_node() -> None:
    with mock.patch.object(wallet.requests, "post", _wallet_post(R1006)):
        with pytest.raises(WrongNetworkError):
            wallet.verify_wallet_address_on_chain(UID, rpc_url="https://rpc.example")


@pytest.mark.usefixtures("book_with_wallet")
def test_wallet_verify_passes_on_r1007() -> None:
    with mock.patch.object(wallet.requests, "post", _wallet_post(R1007)):
        assert wallet.verify_wallet_address_on_chain(UID, rpc_url="https://rpc.example") == \
            wallet.predict_wallet_address(UID)
