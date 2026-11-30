"""A plain value transfer (no calldata) to an address that holds code is refused before anything
is signed: the caller is pointed at the contract's own deposit function. The RPC answers here are
a scripted test fixture (patch.object on _rpc_call)."""
from unittest.mock import MagicMock, patch

import pytest

from citrate_sdk.client import CONTRACT_RECIPIENT, CitrateClient
from citrate_sdk.errors import CitrateError

# The live 40204 book (citrate-chain contracts/addresses/40204.json, r1007): both are contracts.
WRAPPED_SALT = "0xaa918302b94a4b0e75e01e019cc6b819b4f7c906"
ENTRY_POINT = "0x97d5391a647429233e202f99231743c53a648f3c"
PLAIN = "0x1111111111111111111111111111111111111111"


def _client():
    c = CitrateClient(rpc_url="http://example", allow_insecure_http=True)
    km = MagicMock()
    km.get_address.return_value = "0x9858effd232b4033e47d90003d41ec34ecaeda94"
    km.sign_transaction.return_value = "0xsigned"
    c.key_manager = km
    return c


def _rpc(methods, code_fails=False):
    def answer(method, params=None):
        methods.append(method)
        if method == "eth_getCode":
            if code_fails:
                raise CitrateError("unavailable")
            return "0x6080604052" if params[0].lower() in (WRAPPED_SALT, ENTRY_POINT) else "0x"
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
    assert CONTRACT_RECIPIENT == "This address is a contract. Use its deposit function instead."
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
