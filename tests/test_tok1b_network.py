"""TOK1B address book + "not on this network" refusals.

Since 2026-12-11 the live network on chain id 40204 is TOK1B (block 0 0xe3696904...f82e). The
vendored federation artifact is schema 2 (``chain.bookKind`` "tok1b"): the account stack is
EntryPoint / PQAccount / PQAccountFactory / Paymaster, membership is MemberSBTv2 / NodeGrantPool,
and the r1007 wallet factory, paymaster, member token, stake vault and compute marketplace are
not on it. A helper that needs one of those raises ``NotOnThisNetworkError`` before any RPC
call. It never falls back to an address of an earlier network.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

import citrate_sdk
from citrate_sdk._generated import contract
from citrate_sdk.errors import CitrateError, NotOnThisNetworkError
from citrate_sdk.identity import wallet

TOK1B = "0xe369690404ecbcaeeeca7e9706ee0398e25c8d35e49c9752ff3fa94fdcdff82e"
R1007 = "0xcf68634502b4fca1e977ac8dd35aa006bb40c04208d5cd55f1c2b508bba96631"
UID = "0x" + "42" * 32
REPO = Path(__file__).resolve().parent.parent
R1007_FACTORY = "0x6ee3b59099c9c812cdf1c9e7e6ff166b2558434c"
R1007_WALLET = "0x2d742b98d867fc7363f530dd6d756622e4eb768d"


# ── the vendored book ────────────────────────────────────────────────────────

def test_book_is_schema_2_tok1b_with_the_tok1b_genesis() -> None:
    doc = contract.federation_contract()
    assert doc["schemaVersion"] == 2
    assert doc["chain"]["bookKind"] == "tok1b"
    assert contract.book_kind() == "tok1b"
    assert contract.chain_id() == 40204
    assert contract.genesis_hash() == TOK1B
    assert contract.genesis_hash() != R1007
    assert contract.rpc_url() == "https://rpc.citrate.ai"


def test_book_names_the_pq_account_stack_and_tok1b_membership() -> None:
    aa = contract.aa_stack()
    assert aa["EntryPoint"] == "0x6d4179b8d1e8a0e66eefd1726782aaf7f519019c"
    assert aa["PQAccountFactory"] == "0x24f277ecf319748da2bf58b217b3de9009b0fa5b"
    assert aa["PQAccount"] == "0x9a3086fe346a8da51e17a2d89e36d5e74fdee4d8"
    assert aa["Paymaster"] == "0x3a515eed7191df0f8b453ecd974b6551c9a7d258"
    m = contract.membership()
    assert m["MemberSBTv2"] == "0xb35848ea81b1070849641d382b6052b486c7ad3c"
    assert m["NodeGrantPool"] == "0xb5033704675414a784e0b82a4d8dba7e18b635cb"
    names = contract.contracts()
    assert names["ModelRegistry"] == "0xffaaff22a2383839ae7d7ba5e8d08c192453e5ca"
    assert names["InferenceRouter"] == "0x9f150242f2788d5bdea92fa61e934785574ba649"
    assert len(names) == 36


def test_a_contract_that_is_not_on_tok1b_is_absent_not_a_zero_address() -> None:
    aa = contract.aa_stack()
    for gone in ("CitrateWallet", "CitrateWalletFactory", "CitratePaymaster",
                 "WebAuthnP256Validator", "CitrateECDSAValidator"):
        assert gone not in aa
    m = contract.membership()
    assert m["CitrateMemberSBT"] is None
    assert m["MembershipStakeVault"] is None
    for gone in ("ComputeMarketplace", "ComputePoolTraining", "ComputePricingOracle",
                 "CitrateMemberSBT", "ValidatorRegistry"):
        assert gone not in contract.contracts()
    assert "0x" + "00" * 20 not in json.dumps(contract.federation_contract())


def test_book_carries_no_r1007_address() -> None:
    blob = json.dumps(contract.federation_contract()).lower()
    for dead in ("0x97d5391a", "0x6ee3b590", "0x2d742b98", "0x5a1e2d73", "0x88316513",
                 "0xd6632ea2", "0x2fec2ac1", "0x4c367f77", R1007):
        assert dead not in blob, dead


# ── require_address ──────────────────────────────────────────────────────────

def test_require_address_returns_a_book_address() -> None:
    assert contract.require_address("aaStack", "EntryPoint") == contract.aa_stack()["EntryPoint"]
    assert contract.require_address("contracts", "ModelRegistry") == contract.contracts()["ModelRegistry"]
    assert contract.require_address("membership", "MemberSBTv2") == contract.membership()["MemberSBTv2"]


@pytest.mark.parametrize(("group", "name"), [
    ("aaStack", "CitrateWalletFactory"),
    ("membership", "CitrateMemberSBT"),
    ("contracts", "ComputeMarketplace"),
])
def test_require_address_refuses_an_absent_name_with_a_typed_error(group: str, name: str) -> None:
    with pytest.raises(NotOnThisNetworkError) as e:
        contract.require_address(group, name)
    assert e.value.error_code == "NOT_ON_THIS_NETWORK"
    assert f"{name} is not on this network" in str(e.value)
    assert TOK1B in str(e.value)
    assert e.value.details == {"contract": name, "group": group, "genesisHash": TOK1B, "bookKind": "tok1b"}
    assert isinstance(e.value, CitrateError)


def test_require_address_refuses_an_unknown_group() -> None:
    with pytest.raises(CitrateError):
        contract.require_address("precompiles", "ModelDeploy")


def test_the_error_is_exported_from_the_package_root() -> None:
    assert citrate_sdk.NotOnThisNetworkError is NotOnThisNetworkError


# ── the r1007 smart-wallet helpers ───────────────────────────────────────────

def test_predict_wallet_address_refuses_by_default() -> None:
    with pytest.raises(NotOnThisNetworkError, match="CitrateWalletFactory is not on this network"):
        wallet.predict_wallet_address(UID)


def test_predict_wallet_address_refuses_when_only_one_input_is_given() -> None:
    with pytest.raises(NotOnThisNetworkError, match="CitrateWallet is not on this network"):
        wallet.predict_wallet_address(UID, factory=R1007_FACTORY)
    with pytest.raises(NotOnThisNetworkError, match="CitrateWalletFactory is not on this network"):
        wallet.predict_wallet_address(UID, implementation=R1007_WALLET)


def test_predict_wallet_address_still_computes_for_caller_supplied_inputs() -> None:
    assert wallet.predict_wallet_address(
        UID,
        factory="0x9Ac05AD65C9E8E48Fbb41dDE029512afA5346C85",
        implementation="0x2D742B98D867Fc7363F530DD6d756622e4Eb768D",
    ) == "0x6Ef7617980a1fe91D3449315E8D48f99A68Bb5eA"


def test_verify_wallet_address_on_chain_refuses_by_default_before_any_request() -> None:
    with mock.patch("citrate_sdk.identity.wallet.requests.post") as post:
        with pytest.raises(NotOnThisNetworkError):
            wallet.verify_wallet_address_on_chain(UID, rpc_url="https://rpc.citrate.ai")
    post.assert_not_called()


# ── the sync script's shape gate ─────────────────────────────────────────────

def _sync_check(tmp_path: Path, doc: dict[str, Any]) -> subprocess.CompletedProcess[str]:
    fed = tmp_path / "fed"
    (fed / "contract").mkdir(parents=True)
    (fed / "contract" / "federation-contract.json").write_text(
        json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return subprocess.run(
        [sys.executable, str(REPO / "scripts" / "sync_contract.py"), "--check"],
        capture_output=True, text=True, check=False,
        env={"PATH": os.environ.get("PATH", ""), "CITRATE_FEDERATION_DIR": str(fed)},
    )


def test_sync_check_accepts_the_vendored_schema_2_artifact(tmp_path: Path) -> None:
    fed = tmp_path / "fed"
    (fed / "contract").mkdir(parents=True)
    vendored = REPO / "citrate_sdk" / "_generated" / "federation_contract.json"
    (fed / "contract" / "federation-contract.json").write_bytes(vendored.read_bytes())
    r = subprocess.run(
        [sys.executable, str(REPO / "scripts" / "sync_contract.py"), "--check"],
        capture_output=True, text=True, check=False,
        env={"PATH": os.environ.get("PATH", ""), "CITRATE_FEDERATION_DIR": str(fed)},
    )
    assert r.returncode == 0, r.stderr


def test_sync_check_refuses_other_schemas_and_a_non_tok1b_book(tmp_path: Path) -> None:
    doc = contract.federation_contract()
    cases: list[tuple[dict[str, Any], str]] = [
        ({**doc, "schemaVersion": 1}, "schemaVersion 1"),
        ({**doc, "schemaVersion": 3}, "schemaVersion 3"),
        ({**doc, "chain": {k: v for k, v in doc["chain"].items() if k != "bookKind"}}, "bookKind"),
        ({**doc, "aaStack": {k: v for k, v in doc["aaStack"].items() if k != "EntryPoint"}}, "EntryPoint"),
    ]
    for i, (bad, why) in enumerate(cases):
        r = _sync_check(tmp_path / str(i), bad)
        assert r.returncode == 1, (why, r.stdout)
        assert why in r.stderr, r.stderr
