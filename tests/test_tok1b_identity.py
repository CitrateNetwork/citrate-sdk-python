"""Cross-client goldens from citrate-pqc 37b956ce and citrate-chain bcffc385."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
from cryptography.exceptions import UnsupportedAlgorithm

from citrate_sdk._generated import contract
from citrate_sdk.identity import (
    IdentityClient,
    IdentityError,
    IdTokenError,
    _dual,
    verify_id_token,
)
from citrate_sdk.memory import MemoryClient
from citrate_sdk.memory import MemoryError as GatewayMemoryError

FIXTURES = Path(__file__).parent / "fixtures"
G = json.loads((FIXTURES / "jws-dual-v1.json").read_text())
NOW = G["claims"]["iat"] + 100


def _verify(**changes: Any) -> dict[str, Any]:
    args: dict[str, Any] = {
        "token": G["id_token"],
        "issuer": G["claims"]["iss"],
        "audience": G["claims"]["aud"],
        "jwks": [G["rsa_jwk"]],
        "now_ms": NOW * 1000,
        "nonce": G["claims"]["nonce"],
        "pq_pin": G["pin"],
        "citrate_pq_sig": G["citrate_pq_sig"],
    }
    return verify_id_token(**{**args, **changes})


def test_dual_golden_and_key_rotation() -> None:
    assert _verify() == G["claims"]
    assert (
        _verify(pq_pin="retiring:" + G["pq_jwk"]["pub"] + "," + G["pin"]) == G["claims"]
    )


@pytest.mark.parametrize(
    "change",
    [
        {"pq_pin": None},
        {"pq_pin": ""},
        {"pq_pin": "wrong:" + G["pq_jwk"]["pub"]},
        {"pq_pin": G["pin"] + "," + G["pin"]},
        {"pq_pin": "i:AA"},
        {"pq_pin": None, "citrate_pq_sig": None},
        {"citrate_pq_sig": None},
        {"citrate_pq_sig": "x.y"},
        {"citrate_pq_sig": G["citrate_pq_sig"] + "="},
        {"citrate_pq_sig": G["citrate_pq_sig"][:-4] + "AAAA"},
        {"token": G["id_token"][:-4] + "AAAA"},
        {"nonce": "wrong"},
        {"issuer": "wrong"},
        {"audience": "different"},
        {"now_ms": (G["claims"]["exp"] + 1000) * 1000},
        {"jwks": [G["rsa_jwk"], G["rsa_jwk"]]},
        {"jwks": [{**G["rsa_jwk"], "n": "AQAB"}]},
        {"jwks": [G["rsa_jwk"], G["pq_jwk"]], "pq_pin": None},
    ],
)
def test_dual_refusals(change: dict[str, Any]) -> None:
    with pytest.raises(IdTokenError):
        _verify(**change)


def test_dual_flows_and_memory_header(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("citrate_sdk.identity.jwt.time.time", lambda: NOW)
    issuer = G["claims"]["iss"]
    tokens = {
        "id_token": G["id_token"],
        "access_token": "opaque",
        "citrate_pq_sig": G["citrate_pq_sig"],
    }

    def transport(
        method: str, url: str, headers: dict[str, str], body: Any
    ) -> tuple[int, Any]:
        if url.endswith("openid-configuration"):
            return 200, {"issuer": issuer, "token_endpoint": issuer + "/token"}
        if url.endswith("/jwks"):
            return 200, {"keys": [G["rsa_jwk"]]}
        return 200, tokens

    c = IdentityClient("citrate-core", "x", transport=transport, pq_pin=G["pin"])
    granted = c.exchange_code("code", "v" * 43, G["claims"]["nonce"])
    assert granted.citrate_pq_sig == G["citrate_pq_sig"]
    assert c.refresh("rt", G["claims"]["sub"]).citrate_pq_sig == G["citrate_pq_sig"]
    assert c.siwe_verify("message", "sig")["citrate_pq_sig"] == G["citrate_pq_sig"]
    seen = Mock(return_value=(200, {}))
    mem = MemoryClient("https://gw.example", transport=seen, tokens=granted)
    with pytest.raises(GatewayMemoryError):
        MemoryClient("http://gw.example", transport=seen, tokens=granted)
    mem.health()
    assert seen.call_args.args[2] == {}
    mem.org("example").layout()
    headers = seen.call_args.args[2]
    assert headers["authorization"] == "Bearer " + G["id_token"]
    assert headers["X-Citrate-PQ-Sig"] == G["citrate_pq_sig"]
    mem.org("example").assert_("r", "content")
    assert seen.call_args.args[2]["X-Citrate-PQ-Sig"] == G["citrate_pq_sig"]
    del tokens["citrate_pq_sig"]
    with pytest.raises(IdTokenError):
        c.refresh("rt", G["claims"]["sub"])
    with pytest.raises(IdTokenError):
        c.siwe_verify("message", "sig")


def test_wallet_sdk_identity_vector() -> None:
    vector = json.loads((FIXTURES / "mldsa65_identity_dual_jws.json").read_text())
    key, sig, msg = (bytes.fromhex(vector[k]) for k in ("pk", "sig", "msg"))
    assert _dual._verify_pq(key, sig, msg)
    assert not _dual._verify_pq(key, sig, msg + b"x")


@pytest.mark.parametrize("error", [ImportError(), UnsupportedAlgorithm("unavailable")])
def test_backend_unavailable(monkeypatch: pytest.MonkeyPatch, error: Exception) -> None:
    monkeypatch.setattr(_dual, "_verify_pq", Mock(side_effect=error))
    with pytest.raises(IdTokenError, match="provider unavailable"):
        _verify()


def test_pq_account_read() -> None:
    account = {
        "chainId": 40204,
        "factory": contract.aa_stack()["PQAccountFactory"],
        "configHash": "0x" + "11" * 32,
        "account": "0x" + "12" * 20,
        "deployed": False,
        "factoryData": "0xabcdef12",
        "warnings": ["no_guardians"],
    }
    transport = Mock(return_value=(200, account))
    c = IdentityClient("citrate-core", "x", transport=transport)
    assert c.pq_account("token") == account
    transport.assert_called_once_with(
        "GET",
        contract.identity()["issuer"] + "/aa/pq-account",
        {"authorization": "Bearer token"},
        None,
    )
    changes: list[dict[str, Any]] = [
        {"chainId": 1},
        {"factory": "0x" + "00" * 20},
        {"deployed": 1},
        {"account": "0x01"},
    ]
    for change in changes:
        transport.return_value = (200, {**account, **change})
        with pytest.raises(IdentityError):
            c.pq_account("token")
    transport.return_value = (404, {"error": "no_account"})
    with pytest.raises(IdentityError) as err:
        c.pq_account("token")
    assert err.value.status == 404


def test_starter_salt_status_only() -> None:
    status = {
        "state": "pending",
        "amountWei": "10000000000000000000",
        "period": "daily",
        "nextEligibleAt": "2026-12-29T01:34:21Z",
    }
    transport = Mock(return_value=(200, status))
    c = IdentityClient("citrate-core", "x", transport=transport)
    with pytest.raises(IdentityError):
        c.starter_salt_status("")
    transport.assert_not_called()
    assert c.starter_salt_status("token") == status
    transport.assert_called_once_with(
        "GET",
        contract.identity()["issuer"] + "/faucet/starter",
        {"authorization": "Bearer token"},
        None,
    )
    changes: list[dict[str, Any]] = [
        {"state": "sent"},
        {"state": "unknown"},
        {"amountWei": -1},
        {"period": "weekly"},
        {"nextEligibleAt": "invalid"},
        {"txHash": "123"},
    ]
    for change in changes:
        transport.return_value = (200, {**status, **change})
        with pytest.raises(IdentityError):
            c.starter_salt_status("token")
    transport.return_value = (403, {})
    with pytest.raises(IdentityError) as err:
        c.starter_salt_status("token")
    assert err.value.status == 403
