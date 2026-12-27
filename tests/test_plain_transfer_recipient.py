"""A plain value transfer (no calldata) to an address that holds code is refused before anything
is signed: the caller is pointed at the contract's own deposit function. The RPC answers here are
a scripted test fixture (patch.object on _rpc_call)."""
from unittest.mock import MagicMock, patch

import pytest
from eth_utils import keccak

from citrate_sdk._generated import contract as _contract
from citrate_sdk.client import CONTRACT_RECIPIENT, CitrateClient
from citrate_sdk.errors import CitrateError
from citrate_sdk.identity.wallet import (
    CITRATE_WALLET_PROXY_CODEHASH,
    CITRATE_WALLET_PROXY_RUNTIME,
    ERC1967_IMPLEMENTATION_SLOT,
)
from tests._chain_rpc import LEGACY_GENESIS

# Two addresses that hold code (the RPC double below answers code for them).
WRAPPED_SALT = "0xaa918302b94a4b0e75e01e019cc6b819b4f7c906"
ENTRY_POINT = "0x97d5391a647429233e202f99231743c53a648f3c"
# The CitrateWallet implementation of the earlier networks. The TOK1B book has none.
R1007_WALLET_IMPL = "0x2d742b98d867fc7363f530dd6d756622e4eb768d"
PLAIN = "0x1111111111111111111111111111111111111111"
# A CitrateWalletFactory smart wallet: Solady's ERC1967 proxy whose implementation slot holds the
# book's CitrateWallet (receive() is empty, so a plain transfer credits the wallet).
SMART_WALLET = "0x2222222222222222222222222222222222222222"
# The same proxy code pointing at some other implementation.
OTHER_PROXY = "0x3333333333333333333333333333333333333333"
OTHER_IMPL = "0x4444444444444444444444444444444444444444"


def _client():
    c = CitrateClient(rpc_url="http://example", allow_insecure_http=True, expected_genesis_hash=LEGACY_GENESIS)
    km = MagicMock()
    km.get_address.return_value = "0x9858effd232b4033e47d90003d41ec34ecaeda94"
    km.sign_transaction.return_value = "0xsigned"
    c.key_manager = km
    return c


def _slot(addr):
    return "0x" + "00" * 12 + addr[2:].lower()


def _rpc(methods, code_fails=False, slot_fails=False):
    def answer(method, params=None):
        methods.append(method)
        if method == "eth_getCode":
            if code_fails:
                raise CitrateError("unavailable")
            if params[0].lower() in (SMART_WALLET, OTHER_PROXY):
                return CITRATE_WALLET_PROXY_RUNTIME
            return "0x6080604052" if params[0].lower() in (WRAPPED_SALT, ENTRY_POINT) else "0x"
        if method == "eth_getStorageAt":
            if slot_fails:
                raise CitrateError("unavailable")
            assert params[1] == ERC1967_IMPLEMENTATION_SLOT
            impl = R1007_WALLET_IMPL if params[0].lower() == SMART_WALLET else OTHER_IMPL
            return _slot(impl)
        if method == "eth_getTransactionCount":
            return "0x0"
        if method == "eth_sendRawTransaction":
            return "0x" + "22" * 32
        raise AssertionError(f"unexpected {method}")

    return answer


@pytest.mark.parametrize("to", [WRAPPED_SALT, ENTRY_POINT])
def test_value_to_wrapped_salt_and_entry_point_is_refused(to):
    c = _client()
    methods: list[str] = []
    with patch.object(c, "_rpc_call", side_effect=_rpc(methods)), patch.object(c, "verify_network"), patch.object(
        c, "_eip155_chain_id", return_value=40204
    ):
        with pytest.raises(CitrateError) as e:
            c._sign_and_send(to, "0x", 10**18, 21_000)
    assert str(e.value) == CONTRACT_RECIPIENT
    assert CONTRACT_RECIPIENT == (
        "This address is a contract, so a plain transfer to it may never be credited to anyone. "
        "Use the contract's own deposit function instead."
    )
    assert "\u2014" not in CONTRACT_RECIPIENT
    assert "eth_sendRawTransaction" not in methods
    c.key_manager.sign_transaction.assert_not_called()


def test_value_to_a_plain_account_is_sent_as_before():
    c = _client()
    methods: list[str] = []
    with patch.object(c, "_rpc_call", side_effect=_rpc(methods)), patch.object(c, "verify_network"), patch.object(
        c, "_eip155_chain_id", return_value=40204
    ):
        tx_hash = c._sign_and_send(PLAIN, "0x", 5, 21_000)
    assert tx_hash.startswith("0x")
    assert methods[0] == "eth_getCode" and methods[-1] == "eth_sendRawTransaction"


def test_a_call_with_calldata_is_not_checked():
    c = _client()
    methods: list[str] = []
    with patch.object(c, "_rpc_call", side_effect=_rpc(methods)), patch.object(c, "verify_network"), patch.object(
        c, "_eip155_chain_id", return_value=40204
    ):
        c._sign_and_send(WRAPPED_SALT, "0xd0e30db0", 5, 60_000)
    assert "eth_getCode" not in methods


def test_unreadable_recipient_code_is_refused():
    c = _client()
    methods: list[str] = []
    with patch.object(c, "_rpc_call", side_effect=_rpc(methods, code_fails=True)), patch.object(
        c, "verify_network"
    ), patch.object(c, "_eip155_chain_id", return_value=40204):
        with pytest.raises(CitrateError) as e:
            c._sign_and_send(PLAIN, "0x", 5, 21_000)
    assert "could not check the recipient" in str(e.value)
    c.key_manager.sign_transaction.assert_not_called()


# R5 B1 (2026-11-30): a member's smart wallet is a contract that accepts a plain transfer.


def _send(to, **kw):
    c = _client()
    methods: list[str] = []
    with patch.object(c, "_rpc_call", side_effect=_rpc(methods, **kw)), patch.object(
        c, "verify_network"
    ), patch.object(c, "_eip155_chain_id", return_value=40204):
        try:
            return c, methods, c._sign_and_send(to, "0x", 10**18, 21_000), None
        except CitrateError as e:
            return c, methods, None, e


def test_value_to_a_citrate_wallet_is_sent_on_a_network_that_has_the_wallet():
    book = {**_contract.aa_stack(), "CitrateWallet": R1007_WALLET_IMPL}
    with patch.object(_contract, "aa_stack", return_value=book):
        c, methods, tx_hash, err = _send(SMART_WALLET)
    assert err is None and tx_hash is not None
    assert methods[:2] == ["eth_getCode", "eth_getStorageAt"]
    assert methods[-1] == "eth_sendRawTransaction"


def test_value_to_a_wallet_proxy_is_refused_without_a_citrate_wallet():
    assert "CitrateWallet" not in _contract.aa_stack()
    c, methods, _, err = _send(SMART_WALLET)
    assert err is not None and str(err) == CONTRACT_RECIPIENT
    assert "eth_sendRawTransaction" not in methods
    c.key_manager.sign_transaction.assert_not_called()


def test_the_same_proxy_code_for_another_implementation_is_refused():
    c, methods, _, err = _send(OTHER_PROXY)
    assert err is not None and str(err) == CONTRACT_RECIPIENT
    c.key_manager.sign_transaction.assert_not_called()


def test_an_unreadable_implementation_slot_is_refused():
    c, methods, _, err = _send(SMART_WALLET, slot_fails=True)
    assert err is not None and "could not check the recipient" in str(err)
    c.key_manager.sign_transaction.assert_not_called()


def test_the_wallet_proxy_definition_is_the_factory_one():
    # One definition for Core and the SDKs: Solady's ERC1967 proxy runtime (LibClone, the code
    # CitrateWalletFactory deploys; the same bytes the wallet address prediction hashes) and its
    # codehash, pinned here and in Core's transfer guard.
    assert CITRATE_WALLET_PROXY_RUNTIME == (
        "0x363d3d373d3d363d7f360894a13ba1a3210667c828492db98dca3e2076"
        "cc3735a920a3ca505d382bbc545af43d6000803e6038573d6000fd5b3d6000f3"
    )
    assert CITRATE_WALLET_PROXY_CODEHASH == "0x" + keccak(bytes.fromhex(CITRATE_WALLET_PROXY_RUNTIME[2:])).hex()
    # Solady LibClone.ERC1967_CODE_HASH at citrate-chain's pinned lib/kernel/lib/solady.
    assert CITRATE_WALLET_PROXY_CODEHASH == "0xaaa52c8cc8a0e3fd27ce756cc6b4e70c51423e9b597b11f32d3e49f8b1fc890d"
    assert ERC1967_IMPLEMENTATION_SLOT == "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
