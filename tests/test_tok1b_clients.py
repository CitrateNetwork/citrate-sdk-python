"""Transport assertions for the TOK1B client and CLI. No node or real keys required."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from citrate_sdk import CitrateClient, cli
from citrate_sdk._generated import contract
from citrate_sdk.errors import CitrateError, ModelNotFoundError, WrongNetworkError
from citrate_sdk.models import ModelConfig
from tests.test_pba_r2_l6b_042_chain_pin import WRITES

ADDRESS = "0x" + "ab" * 20


def test_model_wire_format(monkeypatch: pytest.MonkeyPatch) -> None:
    c = CitrateClient()
    summary = {
        "id": "0xaa",
        "model_id": "0xaa",
        "name": "example",
        "owner": ADDRESS,
        "version": "1",
    }
    detail = {
        **summary,
        "metadata": {"name": "example"},
        "usage_stats": {"total_inferences": 1},
    }
    rpc = Mock(
        side_effect=[
            {"models": []},
            {"models": [summary]},
            {"model": detail},
            {"model": None},
        ]
    )
    monkeypatch.setattr(c, "_rpc_call", rpc)
    assert c.list_models(limit=1) == []
    rpc.assert_called_with("citrate_listModels", [None, 1])
    assert c.list_models(ADDRESS, 2) == [summary]
    rpc.assert_called_with("citrate_listModels", [ADDRESS, 2])
    assert c.get_model_info("0xaa") == detail
    rpc.assert_called_with("citrate_getModel", ["0xaa"])
    with pytest.raises(ModelNotFoundError):
        c.get_model_info("0xaa")


@pytest.mark.parametrize(
    "owner,limit", [("", 1), ("invalid", 1), (None, -1), (None, True), (None, 2**64)]
)
def test_invalid_filters_never_turn_into_unfiltered_queries(
    owner: Any, limit: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = CitrateClient()
    rpc = Mock()
    monkeypatch.setattr(c, "_rpc_call", rpc)
    with pytest.raises(CitrateError):
        c.list_models(owner, limit)
    rpc.assert_not_called()


@pytest.mark.parametrize("result", [{"models": 1}, {"models": ["model"]}, "not models"])
def test_malformed_model_results(result: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    c = CitrateClient()
    monkeypatch.setattr(c, "_rpc_call", Mock(return_value=result))
    with pytest.raises(CitrateError):
        c.list_models()


@pytest.mark.parametrize("action", ["model", "contract", "inference", "transfer"])
def test_direct_writes_refused_before_side_effects(
    action: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    c = CitrateClient()
    rpc = Mock(return_value={"hash": contract.genesis_hash()})
    signer, upload = Mock(), Mock()
    monkeypatch.setattr(c, "_rpc_call", rpc)
    monkeypatch.setattr(c, "key_manager", signer)
    monkeypatch.setattr(c, "_upload_to_ipfs", upload)
    model = tmp_path / "m.onnx"
    model.write_bytes(b"local")
    with pytest.raises(CitrateError, match="PQAccount") as err:
        if action == "model":
            c.deploy_model(model, ModelConfig(name="test", encrypted=True))
        elif action == "inference":
            c.inference("m", {})
        elif action == "contract":
            c.deploy_contract("0x1234")
        else:
            c._sign_and_send(ADDRESS, "0x", 1, 21000)
    assert err.value.error_code == "PQ_ACCOUNT_REQUIRED"
    rpc.assert_called_once_with("eth_getBlockByNumber", ["0x0", False])
    assert not signer.mock_calls
    upload.assert_not_called()


@pytest.mark.parametrize("name,write", WRITES)
def test_managers_reject_tok1b(name: str, write: Any) -> None:
    rpc = Mock(side_effect=["0x9d0c", {"hash": contract.genesis_hash()}])
    with pytest.raises(CitrateError, match="PQAccount"):
        write(rpc)
    assert rpc.call_count == 2, name


def test_disabling_genesis_checks_does_not_enable_tok1b_writes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    c = CitrateClient(expected_genesis_hash=None)
    monkeypatch.setattr(c, "key_manager", Mock())
    rpc = Mock()
    monkeypatch.setattr(c, "_rpc_call", rpc)
    with pytest.raises(WrongNetworkError):
        c._sign_and_send(ADDRESS, "0x", 1, 21000)
    rpc.assert_not_called()


def test_doctor_checks_node_identity_and_only_prints_public_fields(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    node = {
        "chainId": "0x9d0c",
        "genesisHash": contract.genesis_hash(),
        "gitSha": "bcffc3854fae",
        "syncState": {"state": "synced"},
        "other": "hidden",
    }
    rpc = Mock(side_effect=["0x9d0c", {"hash": node["genesisHash"]}, node] * 2)
    monkeypatch.setattr(CitrateClient, "_rpc_call", rpc)
    assert cli.main(["doctor"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["chainId"] == 40204
    assert report["gitSha"] == node["gitSha"]
    assert report["genesisHash"] == node["genesisHash"]
    assert report["syncState"] == "synced"
    assert report["aaStack"] == contract.aa_stack()
    assert "other" not in report
    node["genesisHash"] = "0x" + "00" * 32
    assert cli.main(["doctor"]) == 1
    assert not capsys.readouterr().out
