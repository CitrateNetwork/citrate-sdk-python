"""DEVX-S0 / F1: the vendored federation contract pins the TOK1B book (genesis 0xe3696904...).

citrate-chain contracts/addresses/40204.json (bookKind tok1b; every contract is in block 0), via
citrate-federation gen-contract (schema 2). tests/test_tok1b_network.py covers the refusals.
"""
from __future__ import annotations

from citrate_sdk._generated import contract


def test_chain_id_is_40204():
    assert contract.chain_id() == 40204
    assert contract.rpc_url() == "https://rpc.citrate.ai"
    assert contract.ws_url() == "wss://rpc.citrate.ai/ws"


def test_aa_stack_pins_the_tok1b_addresses():
    aa = contract.aa_stack()
    assert aa["EntryPoint"] == "0x6d4179b8d1e8a0e66eefd1726782aaf7f519019c"
    assert aa["PQAccountFactory"] == "0x24f277ecf319748da2bf58b217b3de9009b0fa5b"
    assert aa["Paymaster"] == "0x3a515eed7191df0f8b453ecd974b6551c9a7d258"
    # The r1006 / r1007 account stack is not on TOK1B.
    assert "CitrateWalletFactory" not in aa and "CitratePaymaster" not in aa


def test_membership_addresses_present():
    m = contract.membership()
    assert m["MemberSBTv2"] == "0xb35848ea81b1070849641d382b6052b486c7ad3c"
    assert m["NodeGrantPool"] == "0xb5033704675414a784e0b82a4d8dba7e18b635cb"
    assert m["CitrateMemberSBT"] is None and m["MembershipStakeVault"] is None


def test_entitlement_vocabulary():
    assert contract.entitlement_tiers() == [
        "public", "commercial", "commercial.kyc", "academic", "confidential",
    ]
    assert contract.kyc_baseline_tier() == "commercial.kyc"


def test_identity_and_gateway_endpoints():
    idn = contract.identity()
    assert idn["issuer"] == "https://auth.citrate.ai"
    assert idn["entitlementClaim"] == "https://citrate.ai/entitlement"
    assert "wallet" in idn["scopes"] and "kyc" in idn["scopes"]
    assert contract.gateway()["baseUrl"] == "https://infer.citrate.ai"


def test_no_dead_dcp1_addresses_leak():
    import json
    blob = json.dumps(contract.federation_contract()).lower()
    for dead in ("0x5a45b6f8", "0xf14f56e8", "0x149e85a3", "0x0aceb7b4"):
        assert dead not in blob, f"stale D-CP-1 address {dead} leaked into the artifact"


def test_no_pre_reroll_addresses_leak():
    """Fresh-keys reroll 2026-09-29 (citrate-chain 0aab474b) retired these."""
    import json
    blob = json.dumps(contract.federation_contract()).lower()
    for dead in ("0xf0badd9e", "0x53fb4bad", "0x2655d9fb", "0xf42a1919"):
        assert dead not in blob, f"pre-reroll address {dead} leaked into the artifact"


def test_no_r0929_addresses_leak():
    """r1005 reroll 2026-10-06 (genesis 0x1dcfc490…, citrate-chain bf551422) retired the 09-29 book."""
    import json
    blob = json.dumps(contract.federation_contract()).lower()
    for dead in ("0xa24aa35f", "0x4c0f8b27", "0xba4abd4f", "0x915fada6", "0xa3512be8", "0x24e2a41e", "0x8e65bff9"):
        assert dead not in blob, f"09-29 address {dead} leaked into the artifact"
