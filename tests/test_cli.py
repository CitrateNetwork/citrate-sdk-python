"""DEVX-S3 / F5 — the citrate CLI (fixes the previously-missing entry point)."""
from __future__ import annotations

import contextlib
import io
import json

import pytest

from citrate_sdk._generated.contract import federation_contract
from citrate_sdk.cli import main


def _run(argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = main(argv)
    return rc, buf.getvalue()


def test_entry_point_resolves_and_help_returns():
    # A bare invocation prints help and returns non-zero (no ModuleNotFoundError).
    rc, _ = _run([])
    assert rc == 2


def test_wallet_predict_matches_onchain_vector():
    # The vector was taken on the r1007 network; TOK1B has no CitrateWalletFactory, so the
    # factory and implementation it was computed for are passed explicitly.
    rc, out = _run(["wallet", "predict", "--user-id", "0x" + "42" * 32,
                    "--factory", "0x6ee3b59099c9c812cdf1c9e7e6ff166b2558434c",
                    "--implementation", "0x2d742b98d867fc7363f530dd6d756622e4eb768d"])
    assert rc == 0
    assert "0xEFf9CC174Cdcbe60FF9D8D2b469Fb94008C8336D" in out


def test_wallet_predict_with_book_defaults_says_not_on_this_network(capsys):
    rc, out = _run(["wallet", "predict", "--user-id", "0x" + "42" * 32])
    assert rc == 1
    assert "address" not in out
    assert "CitrateWalletFactory is not on this network" in capsys.readouterr().err


def test_entitlement_capabilities():
    rc, out = _run(["entitlement", "capabilities", "--tier", "commercial.kyc"])
    assert rc == 0
    assert '"confidential_docs": false' in out
    assert '"ecosystem_tx": true' in out


def test_contract_section():
    rc, out = _run(["contract", "--section", "chain"])
    assert rc == 0
    assert "40204" in out


@pytest.mark.parametrize("args", [[], ["--section", "all"]])
def test_contract_prints_complete_artifact(args):
    rc, out = _run(["contract", *args])
    assert rc == 0
    assert json.loads(out) == federation_contract()


@pytest.mark.parametrize("section", [
    "contracts", "precompiles", "provenance", "chain", "identity", "gateway", "entitlements",
])
def test_contract_prints_only_requested_section(section):
    rc, out = _run(["contract", "--section", section])
    assert rc == 0
    assert json.loads(out) == federation_contract()[section]


def test_contract_aa_keeps_membership():
    rc, out = _run(["contract", "--section", "aa"])
    assert rc == 0
    fc = federation_contract()
    assert json.loads(out) == {"aaStack": fc["aaStack"], "membership": fc["membership"]}


def test_contract_rejects_unknown_section(capsys):
    with pytest.raises(SystemExit) as err:
        main(["contract", "--section", "typo"])
    assert err.value.code == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert "typo" in captured.err
