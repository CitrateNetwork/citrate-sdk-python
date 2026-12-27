---
created: 2026-12-26T23:14:50Z
branch: feat/tok1b-sdk-20261226
author: Citrate SDK maintainers and Codex
status: candidate
sprint: SDK-TOK1B
---

# citrate-sdk-python

> **Unpublished release candidate 0.10.0rc1.** Version 0.9.0 on PyPI still defaults
> to r1007. For TOK1B, [install from the candidate checkout](#install-from-the-candidate-checkout).

*Part of the **[Citrate Network](https://citrate.ai)** — own the means of computation. · [Docs](https://docs.citrate.ai) · [Run a node](https://citrate.ai/download) · [Contribute → free membership](https://github.com/CitrateNetwork/.github/blob/main/CONTRIBUTING.md)*
> The Python SDK and `citrate` CLI for the Citrate Network (chain **40204**) — check the node and chain, inspect models, verify member sessions and call the inference gateway.

## What it is
`citrate-labs-sdk` is the Python client for the Citrate distributed-AI network: a JSON-RPC
`CitrateClient`, managers for compute/learning/staking/treasury/farming, an AES-GCM/HKDF
crypto envelope for encrypted inference, an OpenAI-compatible `GatewayClient`, and a
`citrate` command-line tool. Chain id 40204 is bound from a vendored federation-contract
artifact and enforced at signing time (a hostile RPC cannot make you sign for another
chain). It mirrors the canonical TypeScript SDK (`@citratelabs/sdk`) and may lag it.

See the [release notes](CHANGELOG.md) for migration steps from r1007.

This release carries the **TOK1B** address book (citrate-chain's root book
`contracts/addresses/40204.json`, genesis block `0xe3696904…dff82e`, the live network since
2026-12-11). Several networks share chain id 40204 (r1005, r1006, r1007 and TOK1B do), so before
the client or a manager sends a transaction, and before `verify_wallet_address_on_chain` trusts
the factory, the SDK reads block 0 and raises `WrongNetworkError` (`error_code="WRONG_NETWORK"`)
unless its hash is that genesis. `client.verify_network()` runs the check up front.

A contract that existed only on an earlier network has no entry in the book, and a helper that
needs one raises `NotOnThisNetworkError` (`error_code="NOT_ON_THIS_NETWORK"`) before any RPC call
instead of using an old address. Today that covers `predict_wallet_address` and
`verify_wallet_address_on_chain` with the book defaults: TOK1B has no CitrateWalletFactory
(member accounts there are PQ accounts, which this SDK does not build yet). They still compute
for a factory and implementation you pass for a network that has them.
`citrate_sdk._generated.contract.require_address(group, name)` gives the same check for your own
code. `LiquidStakingPool` is not deployed on TOK1B either, so `StakingManager` has no default
address.

See the concepts in the docs: <https://docs.citrate.ai>.
Depends on a running chain node ([citrate-chain](https://github.com/CitrateNetwork/citrate-chain))
and, for inference, the gateway ([citrate-inference-gateway](https://github.com/CitrateNetwork/citrate-inference-gateway)).

## Prerequisites
```bash
python3 --version   # >= 3.10 (3.10/3.11/3.12 supported)
python3 -m pip --version
# Optional: uv (a uv.lock is committed for reproducible installs)
#   pipx install uv   # or: curl -LsSf https://astral.sh/uv/install.sh | sh
# Optional, only for "Connect it locally": a local Citrate devnet node on :8545
```

## Install from the candidate checkout

Start in the root of the reviewed `citrate-sdk-python` checkout for **0.10.0rc1**.
Confirm the source version before installing in a fresh environment.

```bash
grep -Fx 'version = "0.10.0rc1"' pyproject.toml || exit 1
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
python -c 'import citrate_sdk; assert citrate_sdk.__version__ == "0.10.0rc1"'
citrate contract
```

For development, install with `python -m pip install -e '.[dev]'` or use
`uv sync --frozen --extra dev` and `uv run --frozen pytest` for the locked test environment.

`pyproject.toml` is the single source of truth for dependencies (`requests`, `cryptography`,
`eth-account`, `web3`, `numpy`). The install exposes the `citrate` console script.

### Breaking change for documentation builds

The `[docs]` extra has been removed. Change `citrate-labs-sdk[docs]` to `citrate-labs-sdk`
and declare any Sphinx tools you use in your own documentation project. Atlas generates the
Citrate SDK reference from Python source and CLI help with
`citrate-docs/scripts/gen-api-refs.mjs`.

### Optional economics charts

Simulations and numeric results use NumPy. The eight PNG plotting functions load Matplotlib
only when called and use a private headless canvas. If you previously got Matplotlib through
`[dev]`, manage Matplotlib and its PNG dependencies in your own reviewed charting environment.
The SDK raises `ImportError` when that renderer is unavailable. Importing the economics
package leaves your application's plotting backend unchanged.

## Run locally
This is a library plus a CLI. Install it into your environment, then either import it or use
the CLI:

```bash
citrate --help
citrate doctor --rpc-url https://rpc.citrate.ai
```

### Read the public network

```python
from citrate_sdk import CitrateClient

client = CitrateClient(rpc_url="https://rpc.citrate.ai")
print(client.network_report())
for model in client.list_models(limit=5):
    print(model["id"], model["name"])
```

`doctor` and `network_report()` cross-check chain ID, genesis and `citrate_nodeIdentity`.
They report the node revision, sync state and configured account contracts. Verify deployed
code separately. The SDK refuses legacy direct transactions on TOK1B with
`PQ_ACCOUNT_REQUIRED` before uploading artifacts, signing or sending. Use Core for approved
PQAccount operations. This release does not create member wallets or send UserOperations.

### Verify a first-party Identity session

The default scopes include `offline_access`, so `authorize_url` requests explicit consent
for a refresh token. For an online-only session pass `scopes=["openid", "profile"]`.
Only request offline access when your app needs it, and check `tokens.refresh_token`
before attempting a refresh.

Supply the trusted public pin from the app's deployment configuration. Use `kid:publicKey`
with the ML-DSA-65 public key encoded as unpadded base64url. During rotation, provide two
comma-separated pins with distinct key IDs. Never derive the pin from the token or JWKS.
First-party login, refresh and direct SIWE grants require both RS256 and ML-DSA-65 signatures.
Install the locked `cryptography` build with ML-DSA support. Missing support or a missing
signature fails closed. For multiple audiences the authorized party (`azp`) must match
the client ID. For one audience, `azp` must match whenever present. Ordinary third-party
OIDC clients keep RS256 unless configured with a pin. Passing `citrate_pq_sig` to
`verify_id_token` selects dual verification and requires a trusted pin.

```python
from citrate_sdk.identity import IdentityClient
from citrate_sdk.memory import MemoryClient

# Keep the nonce and PKCE verifier from this session's authorization request.
client = IdentityClient(client_id, redirect_uri, pq_pin=trusted_pin)
tokens = client.exchange_code(code, verifier, nonce)
binding = client.pq_account(tokens.access_token)
status = client.starter_salt_status(tokens.access_token)
memory = MemoryClient(trusted_https_origin, tokens=tokens)
```

The account and starter SALT methods are read-only and require a permitted wallet client.
A binding describes Identity's records. It does not authorize signing. A pending claim is
unsettled. On TOK1B the deprecated `IdentityClient.request_deploy_permit` raises
`NotOnThisNetworkError` before sending any request to Identity. Use Core for PQAccount enrollment.

For authenticated memory routes, pass the whole `TokenSet` so the ID token and
`X-Citrate-PQ-Sig` stay paired. Replace the pair together after refresh.

### Gateway

Call the inference gateway (OpenAI-compatible; needs a `cgk_` key):
```python
import os
from citrate_sdk.gateway import GatewayClient

gw = GatewayClient(api_key=os.environ["CITRATE_GATEWAY_API_KEY"])
print(gw.chat_completions(
    model="gemma-4-E4B-it-Q4_K_M",
    messages=[{"role": "user", "content": "Say hi from Citrate"}],
))
```
`deploy_model` never places key shares in deployment metadata; its key-share check on
caller-supplied metadata is a safety net against accidental inclusion, not a guarantee
against deliberately re-encoded data.

> Security: the client warns/fails on a remote plaintext `http://` RPC (keys and signed
> transactions would go out in cleartext). Loopback `http://` is always allowed; pass
> `allow_insecure_http=True` for a trusted TLS-less internal host.

## Connect locally

Use an isolated development node with its own chain ID for the legacy direct-send examples.
`examples/basic_usage.py`, `encrypted_inference.py` and `marketplace_demo.py` expect a devnet
with chain ID 31337, compatible precompiles, and funded development keys. Do not use member
keys. For a separate legacy network reusing chain ID 40204, explicitly configure its trusted
block-zero hash and contract addresses. `expected_genesis_hash=None` disables writes on 40204.

```python
from citrate_sdk import CitrateClient

local = CitrateClient(rpc_url="http://localhost:8545", chain_id=31337)
print(local.get_chain_id())
```

For the full multi-repo bring-up (chain → identity → bundler → gateway → SDKs), see the
LOCAL_STACK guide at <https://docs.citrate.ai>.

## Verify contracts on CitrateScan
`citrate_sdk.verify` submits Solidity source to CitrateScan, the explorer for chain 40204, through
its Etherscan-compatible API (`https://explorer.citrate.ai/api`). It POSTs `verifysourcecode`,
polls `checkverifystatus`, and returns when the explorer has recompiled the source and matched it
to the code on chain. Input is a forge or hardhat build-info, a hardhat contract artifact, or a
solc standard JSON input. Only the sources the contract's metadata lists are sent, as forge and
hardhat-verify do.

```python
from citrate_sdk import load_build_info, verify_contract

# forge: `forge build --build-info` writes out/build-info/<id>.json with the compiler input.
build_info, _ = load_build_info("out/build-info/<id>.json")
result = verify_contract(
    chain_id=40204,  # optional: sent as Etherscan v2 `chainid`; omit it for a local devnet explorer
    address="0xYourContractAddress",
    build_info=build_info,
    contract="src/MyContract.sol:MyContract",  # or "MyContract" when the name is unique
    constructor_args="0x...",  # optional: the explorer reads them from the creation transaction
)
print(result.status)  # "verified" or "already_verified"

# hardhat: pass the contract artifact; load_build_info follows its .dbg.json.
bi, contract = load_build_info("artifacts/contracts/MyContract.sol/MyContract.json")
verify_contract(chain_id=40204, address="0xYourContractAddress", build_info=bi, contract=contract)
```

`deploy_and_verify` with a local signer is restricted to compatible development or legacy networks.

Keywords:
- `chain_id`: optional. When given, it is sent as Etherscan v2 `chainid` on the submission and on
  every status call. When omitted, no `chainid` is sent, so an explorer for a local devnet with
  another chain id works. This matches `citrate contract verify --chain-id`.
- `explorer_url` (default `https://explorer.citrate.ai/api`), `api_key` (sent as `apikey`; not
  required, and never included in error messages), `compiler_version` (otherwise read from the
  contract metadata), `creation_tx_hash`.
- `wait=False`: return the guid without polling.
- `poll_interval` (3 s) and `timeout` (300 s) for the status polling. A transient error while
  polling (connection reset, request timeout, HTTP 5xx or 429) does not end the wait: the poll is
  retried with a backoff that doubles from `poll_interval` up to `transient_backoff_max` (30 s),
  within `timeout`. A 4xx other than 429, or a `Fail` verdict, ends it. `poll_interval` is at
  least `MIN_POLL_INTERVAL` (5 ms), so 0 does not retry in a tight loop.
- `rate_limit_retries` (3) and `rate_limit_backoff` (5 s) for `Max rate limit reached`. The
  explorer takes one submission per 5 s per IP, so while it has not indexed a just-deployed
  contract, `deploy_and_verify` resubmits at most every `max(poll_interval, rate_limit_backoff)`
  seconds, for up to `index_timeout` (120 s).

`check_verify_status(guid)` and `wait_for_verification(guid)` poll a job you submitted earlier;
pass the same `chain_id` (or none) as the submission. `CitrateClient.deploy_contract` waits up to
`receipt_timeout` (120 s) for the receipt and raises `CitrateError` with code `DEPLOY_FAILED`
when the receipt has status 0.

Errors subclass `VerificationError` (a `CitrateError`):
- `BuildInfoError`: bad input, nothing sent. A plain `forge build` without `--build-info` gets
  this error, with the fix in the message.
- `VerificationFailedError`: `Fail - Unable to verify`.
- `VerificationRejectedError`: the explorer's refusal string.
- `VerificationRateLimitedError`: still rate limited after retries.
- `VerificationTimeoutError`: no verdict yet. The job may still finish.
- `ExplorerResponseError`: the explorer could not be reached or gave an unexpected answer.
  `transient` is true for a transport failure, a timeout, HTTP 5xx and 429.

The explorer accepts at most 64 files and 2 MiB, inline content only.

forge and hardhat can verify against the same API directly. Two details matter on chain 40204:
- **forge:** use `--verifier custom --verifier-url https://explorer.citrate.ai/api --verifier-api-key citrate`.
  With forge 1.5.1, `--verifier etherscan` stops before sending anything ("No known Etherscan API
  URL for chain `40204`"). `--verifier-api-key` must be present, and any value works.
- **hardhat-verify:** give `etherscan.apiKey` as a per-network object (`{ citrate: "citrate" }`)
  with a `customChains` entry for chainId 40204 (`apiURL: "https://explorer.citrate.ai/api"`).
  With hardhat-verify 2.1.3 a single string `apiKey` switches it to Etherscan's v2 mode, which
  ignores `customChains` and sends the request to api.etherscan.io.

## Configuration
| Env var | Default | Purpose |
|---------|---------|---------|
| `CITRATE_RPC_URL` | `http://localhost:8545` | chain JSON-RPC endpoint |
| `CITRATE_PRIVATE_KEY` | — | funded development signer used only by legacy examples |
| `CITRATE_GATEWAY_API_KEY` | — | `cgk_` bearer key for the inference gateway |

`CitrateClient(rpc_url, private_key=None, timeout=..., allow_insecure_http=False, chain_id=None,
expected_genesis_hash=<vendored>)`. The expected chain id (40204), genesis hash (TOK1B) and
gateway base URL come from the vendored federation artifact; `citrate contract` prints the full
table. The managers take the same `chain_id=` / `expected_genesis_hash=` keywords.

## Links
- Docs: <https://docs.citrate.ai>
- Depends on: [citrate-chain](https://github.com/CitrateNetwork/citrate-chain) · [citrate-inference-gateway](https://github.com/CitrateNetwork/citrate-inference-gateway) · [citrate-identity](https://github.com/CitrateNetwork/citrate-identity)
- Parity with: [citrate-sdk-js](https://github.com/CitrateNetwork/citrate-sdk-js) (canonical SDK)
- Contributing (DCO): `CONTRIBUTING.md` · Security: `SECURITY.md` · License: [`LICENSE`](LICENSE)

## License

Licensed under the Apache License, Version 2.0 (see [`LICENSE`](LICENSE)). This is the open-source infrastructure tier of Citrate's open-core model. The commercial application layer is source-available under BUSL-1.1. Licensor: Citrate Inc.
