---
created: 2026-12-26T23:14:50Z
branch: feat/tok1b-sdk-20261226
author: Citrate SDK maintainers and Codex
status: candidate
sprint: SDK-TOK1B
---

# Changelog

All notable changes to `citrate-labs-sdk` are documented here. This project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.10.0rc1] — unpublished candidate

### Migrate to TOK1B

- `authorize_url` adds `prompt=consent` when requesting `offline_access`, including
  the default scopes. Omit `offline_access` for a session without a refresh request.
- The `[dev]` extra no longer installs Matplotlib. All eight economics charts still
  render PNGs when your charting environment provides Matplotlib. Simulations and type
  checks run without a plotting backend.
- Paired Identity grants follow Core's audience and authorized-party rules. Pass a
  trusted `pq_pin` with `citrate_pq_sig` for standalone dual verification.
- **Breaking change for docs builds.** Drop `[docs]` from `citrate-labs-sdk[docs]` and
  declare Sphinx dependencies in your own docs project. Atlas generates the SDK reference
  from source and CLI help with `citrate-docs/scripts/gen-api-refs.mjs`.
- Run `citrate doctor` or `client.network_report()` to check the RPC identity and genesis.
  `list_models(owner, limit)` now sends positional filters and `get_model_info` unwraps the
  node's `model` field. Flat legacy details remain supported.
- Legacy model uploads, on-chain inference, contract deployments and manager transactions
  refuse TOK1B before signing or sending. Move supported member operations to Core.
  For a compatible legacy chain using 40204, supply its trusted genesis and addresses.
  Disabling genesis checks no longer permits sends on 40204.
- First-party clients must set `IdentityClient(..., pq_pin=trusted_pin)`, retain
  `TokenSet.citrate_pq_sig` on login and refresh, and use a cryptography provider with
  ML-DSA-65 support. Standalone verification requires `pq_pin` and `citrate_pq_sig`.
  Third-party OIDC remains available. For Memory, pass `tokens=` and a trusted HTTPS origin.
  The built-in Identity and Memory HTTP transports reject redirects.
- Read the member binding with `pq_account` and the faucet state with `starter_salt_status`.
  Both require an authorized access token. `request_deploy_permit` is deprecated and applies
  only to legacy Kernel wallets. On TOK1B it now raises `NotOnThisNetworkError` before
  contacting Identity. Use Core for PQAccount enrollment.

### Changed

- Breaking (0.x): the vendored address book and the genesis check move from r1007 to the TOK1B
  network (live since 2026-12-11, chain id still 40204). The expected genesis is
  `0xe369690404ecbcaeeeca7e9706ee0398e25c8d35e49c9752ff3fa94fdcdff82e`. The federation artifact
  is schema 2 (`chain.bookKind` is `tok1b`); `scripts/sync_contract.py` refuses any other schema.
- `contract.aa_stack()` names the TOK1B account stack (`EntryPoint`, `PQAccount`,
  `PQAccountFactory`, `Paymaster`, `SenderCreator`, the guardian recovery modules).
  `contract.membership()` names `MemberSBTv2` and `NodeGrantPool`; `CitrateMemberSBT` and
  `MembershipStakeVault` are `None`. `contract.contracts()` is the 36 block-0 contracts of TOK1B.
- New `NotOnThisNetworkError` (`NOT_ON_THIS_NETWORK`), `contract.require_address(group, name)`
  and `contract.book_kind()`. A contract that is not on TOK1B has no entry in the book, and
  `predict_wallet_address` / `verify_wallet_address_on_chain` raise the new error with the book
  defaults (no CitrateWalletFactory or CitrateWallet on TOK1B) before any RPC call. They still
  work with a factory and implementation the caller supplies.
- `TreasuryManager.get_credit_price_usd` fails closed on a stale or unset oracle price (X21, oracle
  v2 ADR fed#745 consumer C9). `BulkComputeGateway.currentCreditPriceUsd()` has no staleness
  check, so the manager first reads the gateway's `oracle()`, its `lastComputeUpdateBlock()` and
  that block's timestamp, and raises the new `PriceUnavailableError` (no price read) when the
  compute price was never set by a committee round, is more than `oracle_staleness_seconds` old
  (new keyword, default `DEFAULT_ORACLE_STALENESS_SECONDS` = 900; a time bound, not a block
  count), or its freshness cannot be read. A 0 or negative bound is refused at construction.

## [0.9.0] - 2026-11-12: the r1007 network

Breaking (0.x minor): the vendored address book and the genesis check move from r1006 to r1007
(live 2026-11-12T14:00Z). A client or manager of this version refuses an r1006 node.

### Changed

- `citrate_sdk/_generated/federation_contract.json` is the r1007 federation contract
  (citrate-federation#579, built from citrate-chain's root book). The expected genesis is r1007's
  block 0, `0xcf68634502b4fca1e977ac8dd35aa006bb40c04208d5cd55f1c2b508bba96631`.
  `CitrateClient`, the write-path managers (`pinned_send`) and
  `verify_wallet_address_on_chain` raise `WrongNetworkError` (`WRONG_NETWORK`) on an r1006 node,
  as they did on r1005. To keep talking to another network, pass `expected_genesis_hash=`.
- The block-0 contract and account-abstraction addresses are unchanged (CREATE2). The 28
  contracts deployed after block 0 (TenantHierarchy, the Quorum registries, the DefensePrime
  registries and others) moved to the r1007 post-genesis deployer's addresses. The root book folds
  them into `contracts()` under their own keys, for example `TenantHierarchy`.

## [0.8.0] - 2026-11-08 — contract verification on CitrateScan

Minor release: new API only, nothing removed or changed in an incompatible way. Publish once the
CitrateScan verify API (v2) serves `verifysourcecode` / `checkverifystatus` at
`DEFAULT_EXPLORER_URL`.

### Added

- `citrate_sdk.verify`: `verify_contract` and `deploy_and_verify` verify Solidity source on
  CitrateScan through its Etherscan-compatible API (`verifysourcecode`, `checkverifystatus`) from
  forge or hardhat build-info, a hardhat artifact, or a standard JSON input, with polling and typed
  errors (`VerificationError` and subclasses). Also `load_build_info`, `parse_build_info`,
  `prepare_standard_json`, `check_verify_status`, `wait_for_verification`.
- `CitrateClient.deploy_contract(data, value=0, gas_limit=None, receipt_timeout=120)`: sign and
  send a contract-creation transaction (same genesis and chain-id checks) and wait for the receipt
  (`DEPLOY_FAILED` on a status-0 receipt).
- Verification details: `chain_id` is optional (sent as `chainid` on the submission and every
  status call only when given, as `citrate contract verify --chain-id`); transient explorer errors
  (transport, timeout, HTTP 5xx and 429) are retried while waiting, with a backoff capped by
  `transient_backoff_max`, and flagged by `ExplorerResponseError.transient`; not-indexed
  resubmissions wait at least `rate_limit_backoff`; transport-error messages never include the API
  key or the request's query string.

### Fixed (review follow-up on #21)

- `wait_for_verification`: the transient backoff exponent is clamped (`transient_backoff`) and
  `poll_interval` is at least `MIN_POLL_INTERVAL` (5 ms), so `poll_interval=0` no longer retries in
  a tight loop and `poll_interval=0.0` with `transient_backoff_max=0.0` can no longer raise
  `OverflowError` after 1024 consecutive transient errors.

## [0.7.0] - 2026-10-27 — r1006 address book and a genesis guard

Held for the r1006 public cutover: publish only after rpc.citrate.ai serves r1006.

### Changed

- Address book follows the r1006 network of 40204 (genesis block
  `0xa3651a272fe411948cbb4cf7cca4cee44be4248d32ab4376cea7636821c6cdd4`). The book is citrate-chain
  `contracts/addresses/r1006/40204.json` (final since a857443e; every contract is in block 0).
  `citrate_sdk/_generated/federation_contract.json` re-synced verbatim via
  `scripts/sync_contract.py` from the citrate-federation gen-contract output (branch
  `beta/fxsdk-r1006-contract`); no hand edits. AA stack: `CitrateWalletFactory 0x6ee3b590…`,
  `CitratePaymaster 0x5a1e2d73…`. Membership: `CitrateMemberSBT 0x88316513…`,
  `MembershipStakeVault 0xd6632ea2…`. Contracts not in r1006 block 0 (`LiquidStakingPool`,
  `CitAgentTimelock`, the DPF and tenant/governance-kit registries) are no longer in
  `contract.contracts()`.
- `StakingManager` without `staking_address` now says that `LiquidStakingPool` is not in the
  r1006 address book.

### Added

- Network guard. r1005 and r1006 share chain id 40204, so the SPY-B-005 / PBA-L6b-042 chain-id
  pins cannot tell them apart. `CitrateClient` reads block 0 before it signs a transaction, the
  Learning/Staking/Classroom/Compute/Treasury/Farming managers before their first write
  (`pinned_send`), and `verify_wallet_address_on_chain` before it trusts the book's factory; each
  raises `WrongNetworkError` (`error_code="WRONG_NETWORK"`) unless the hash is the vendored
  genesis. `client.verify_network()` runs the check up front. `expected_genesis_hash=` overrides
  the hash; `None` skips the check (a local devnet). With a non-vendored `chain_id=` the check is
  off unless a hash is given. Manager reads (`eth_call` views) are not gated: the managers take
  their contract addresses from the caller, not from the vendored book.
- `contract.genesis_hash()`.
- `scripts/sync_contract.py` and `scripts/check-contract-drift.sh` honour
  `CITRATE_FEDERATION_DIR`, and the sync refuses an artifact without a 32-byte `genesisHash`.

### Tests

- `tests/test_r1006_network_guard.py` (24 tests): the r1006 book, no r1005 address, the
  LiquidStakingPool message, and the guard on every path: wrong genesis, missing or unreadable
  block 0 (client and managers, fails closed), a failed check not cached (client and managers:
  a second write after a failure refuses too; fail then succeed reads block 0 twice and a
  success is then cached), opt-out, override.
- `scripts/check_keyshare_wheel.py` (built wheel) answers block 0 with the wheel's vendored
  `genesis_hash()`, so the key-share checks run with the guard on, and it also requires the
  wheel's client to refuse another genesis before sending.
- Wallet-prediction vector `predictAddress(0x4242…)` = `0xEFf9CC17…` for the r1006 factory,
  computed offline; the same formula reproduces r1005's live `0x6Ef76179…`, which stays pinned as
  a formula check. Re-read it from the live factory after the cutover.
- RPC fakes that stand in for a 40204 node answer block 0 with the vendored genesis
  (`tests/_chain_rpc.py` `node_answer`, and the per-file fakes).

### Docs

- README: the r1006 book, the network guard, the devnet opt-out, and "Tokenomics are not yet
  determined; see docs.citrate.ai."

## [0.6.4] - 2026-10-06 — Post-reroll address book (r1005)

### Fixed

- Address book re-synced for the 2026-10-06 r1005 reroll (genesis block `0x1dcfc490…`,
  citrate-chain bf551422; supersedes the 2026-09-29 book this release first carried).
  `citrate_sdk/_generated/federation_contract.json` re-synced verbatim via `scripts/sync_contract.py`
  from citrate-federation `contract/federation-contract.json`. Membership now points at
  `CitrateMemberSBT 0xf8aD11f6…` / `MembershipStakeVault 0xA93F7f68…`.

### Tests

- `test_federation_contract.py` pins the r1005 membership + AA-stack addresses
  (`CitrateWalletFactory 0x9Ac05AD6…`, `CitratePaymaster 0x804a8021…`) and asserts no
  pre-reroll address (09-29 or earlier) leaks.
- Wallet-prediction vector `predictAddress(0x4242…)` = `0x6Ef76179…`, re-read from the live
  factory on rpc.citrate.ai 2026-10-06, updated in `test_identity_wallet.py` and `test_cli.py`.

## [0.6.3] - 2026-09-25 — Hardening

### Changed

- `deploy_model` serialises the transaction payload once, guards those exact
  bytes (duplicate object keys are refused), and sends the same bytes.
  `_send_transaction` accepts an already-serialised JSON payload.
- The key-share guard recognises byte values and their JSON renderings.
- The key-share guard also accepts whole-number floats and signed values as
  byte values, matches the Buffer JSON shape whatever other keys are present,
  and treats uppercase `X`/`Y` like `x`/`y`. It is a safety net against
  accidental inclusion; the SDK never places key shares in metadata itself.

### Tests

- A differential property test runs the share guard against the strict share
  parser and other known hex decoders over generated near-hex input.

## [0.6.2] - 2026-09-25 — Pre-bounty audit remediation (SECURITY)

> **Security advisory: upgrade from 0.6.0 (and any unreleased 0.6.1 build).**
> `CitrateClient.deploy_model` with `encrypted=True` and
> `EncryptionConfig(threshold_shares > 0)` wrote **every Shamir share of the
> model AES key** into the public deploy calldata (`encryption_metadata.key_shares`).
> Anyone reading the chain could rebuild the key and decrypt the uploaded model
> with no private key (PBA-L6b-003, CRITICAL; same design flaw as the JS SDK's
> PBA-L4-001). Models deployed that way should be treated as disclosed: rotate
> (re-encrypt under a new key) and redeploy. Deploys with `threshold_shares=0`
> (the default) were not affected. 0.6.0 is to be yanked on PyPI.

### Security

- **PBA-L6b-003 (CRITICAL):** key shares never enter metadata or calldata.
  `encrypt_model` refuses `threshold_shares > 0`; the new
  `KeyManager.encrypt_model_with_key_shares` requires
  `EncryptionConfig.share_holder_public_keys` (one distinct secp256k1 key per
  share), ECDH-wraps each share to its holder (V2 envelope) and returns the
  envelopes separately. `deploy_model` returns them on
  `ModelDeployment.key_share_envelopes` for **off-chain** delivery; holders open
  theirs with `KeyManager.unwrap_key_share(envelope, owner_public_key)`.
  `deploy_model` also refuses any payload that carries a key-share field.
  Tripwires: a calldata decoder asserts no subset of the deploy calldata
  rebuilds the key, in the test suite and against the built wheel in CI and in
  the publish workflow.
- Shamir hardening (variant of the JS PBA-L4-005): every share is validated
  (integer x in 1..255, distinct, equal non-empty y);
  `reconstruct_key_from_shares(shares, threshold)` takes the threshold from the
  caller; `verify_shares` now checks consistency.
- **PBA-L6b-026:** the transport gate refused plain remote `http://` but passed
  `"\u00a0http://..."` (empty parsed scheme). It now refuses whitespace and
  control characters anywhere, allows only https/http, and refuses an empty
  scheme or host.
- **PBA-L6b-027:** `verify_wallet_address_on_chain` goes through the transport
  gate, asserts `eth_chainId`, and requires factory code.
- **PBA-L6b-028:** the default classroom invite code is
  `secrets.token_urlsafe(16)` (was a millisecond timestamp); it is available as
  `ClassroomManager.last_invite_code`.
- **PBA-L6b-029:** `verify_id_token` requires numeric `exp` and `iat` and
  refuses a `typ` other than `JWT`.
- **PBA-L6b-030:** IPFS downloads stream under `max_bytes` (default 1 GiB) and
  verify `expected_sha256` and self-describing CIDs.
- **PBA-L6b-042:** manager writes assert `eth_chainId` against the pinned chain.

- **Verifier follow-ups (still 0.6.2, unreleased):**
  - Transport-gate hardening: characters outside RFC 3986 and userinfo are
    refused, and the gate checks the same host the HTTP stack connects to
    (PBA-L6b-026 / PBA-L6b-027).
  - IPFS downloads of CIDs that cannot verify their own content need
    `expected_sha256`, or an explicit `verify=False`, which logs a warning
    (PBA-L6b-030).
  - `threshold_shares=1` needs `allow_single_holder_recovery=True`.
  - The deploy guard also refuses values shaped like shares, not only the
    known field names.

- **Round 3 (still 0.6.2, unreleased):**
  - `ClassroomManager` now follows the invite-key flow of ClassroomRegistry
    (citrate-chain #222). `create()` and `rotate_invite_code()` return the
    invite secret in `last_invite_code`. `enroll_with_invite(secret)` signs
    the enrolment. `enroll()` is deprecated.
  - `verify_id_token` refuses an `iat` beyond the clock tolerance in the
    future (parity with the JS SDK).
  - The share guard matches only share-shaped values (x in 1..255 and a y of
    at least 16 bytes), so coordinate-like metadata is no longer refused.

### Changed (breaking)

- `IdentityClient.refresh(refresh_token, expected_sub)`: `expected_sub` is
  required; a refreshed token naming another `sub` is refused.
- `IdentityClient.siwe_challenge()` takes no argument and returns `{"nonce"}`
  (GET, as the authority serves it); build the message with
  `build_siwe_message(...)`. `siwe_verify` returns
  `{"kind": "redirect" | "token", ...}` (the authority never returned the
  access/refresh tokens the old client expected).
- `reconstruct_key_from_shares(shares, threshold)`: threshold is required.
- Endpoint URLs with credentials (`user:pass@host`) or non-RFC-3986
  characters are refused; pass credentials as headers.
- `download_bytes("Qm...")` without `expected_sha256` raises unless
  `verify=False`.
- Unknown `access` / `tier` / `mode` strings raise `ValueError` (PBA-L6b-031)
  instead of silently becoming option 0.

### Fixed

- **PBA-L6b-040:** `ClassroomManager.enroll` encodes `enrollWithCode(bytes)`
  (the contract hashes the raw code); `get_classroom` decodes the struct
  return. A parity test pins every ClassroomRegistry selector.
- **PBA-L6b-041:** `uv.lock` regenerated (cryptography 50.0.1) and checked in
  CI with `uv lock --check`.

## [0.6.1] - 2026-08-02 (never published) — SECREM-02 K3 envelope hardening

**Package metadata (2026-09-24):** Repository, Bug Tracker and Changelog now point at
`github.com/CitrateNetwork/citrate-sdk-python`. The published 0.6.0 pointed at a private
pre-split repo that 404s for the public.

**0.6.0 is YANKED.** It shipped with seven SECREM-02 K3 security tripwires
failing. They were committed red-first (`ac3bfc1`, marked `wip`) and the
implementation never followed; the release went out 33 days later. Details and
proof-of-concept are held in an internal security audit.

### Security

- **`ECDH_SCHEME_V2`** replaces V1 for all new envelopes. V1 derived the
  key-encryption key from a **constant** HKDF salt over the sender's **static**
  identity key, so the KEK was identical for a given (sender, recipient) pair
  forever. V2 mixes a fresh 32-byte `kdf_salt` per envelope, so the KEK is no
  longer **reused or correlatable** across messages to the same recipient.
  **This is NOT forward secrecy (CIT-SDKPY-01).** The ECDH remains
  static-static (the sender's static identity key × the recipient's fixed key),
  and `kdf_salt` ships in the envelope in cleartext — so anyone who compromises
  either static private key re-derives every past and future KEK from the public
  salt and **still decrypts every envelope ever sent to that recipient.** The
  per-message salt prevents KEK reuse; it does not confine a key compromise to a
  single message. Forward secrecy would require an ephemeral per-message key
  (ECIES), which V2 does not use.
- **Both endpoint public keys are now bound into the HKDF `info`.** Previously
  `recipient_public_key` rode in the envelope unauthenticated — a PoC confirmed
  it could be overwritten with `00`×65 and decryption still succeeded with
  identical plaintext. It looked like a control and was not one. Tampering with
  either key field, or with the salt, now changes the derived KEK and the
  AES-GCM unwrap fails its tag check.
- **The legacy cleartext-key envelope is refused on read.** Producing it stopped
  in 2026-06; reading it did not, so the downgrade survived the fix meant to
  close it. An envelope carrying BOTH `wrapped_key` and a cleartext `key` is
  now rejected outright rather than silently preferring the safe field.
- **V1 envelopes are refused.** Fail closed and re-encrypt.
- `verify_model_integrity` uses `hmac.compare_digest` instead of `==`.
- KEKs are zeroized best-effort after use (see `_zeroize` for honest limits).

### Added

- **`decrypt_data(..., expected_sender_public_key=...)`** — pin the sender.
  Static-static ECDH already guarantees the envelope was produced by the holder
  of `sender_public_key`; relabelling someone else's envelope as a trusted
  sender's is refused. What it cannot tell you is whether that key is one you
  trust — anyone may send you a valid envelope under their own key. Pass this
  whenever origin matters.
- **`CitrateClient(timeout=...)`** — the JSON-RPC timeout was hardcoded to 30s
  with no way to change it.

### Fixed

- **`citrate_sdk.__version__` was stuck at `"0.5.0"`.** The published 0.6.0 wheel
  reports itself as 0.5.0 — the 0.5.0 to 0.6.0 bump edited `pyproject.toml` and
  nothing else, so every runtime version check against the published package got
  an answer a full release stale. `pip show` and `importlib.metadata` read
  pyproject while application code reads `__version__`, so the two only
  disagreed where nobody was looking. Now pinned together by a test.
- **`list_models()` returned the raw RPC dict** `{"models": [...]}` despite
  being annotated `-> List[Dict]`. `for m in client.list_models()` iterated
  **dict keys** and yielded the string `"models"` — no exception, silently
  wrong. It now unwraps.
- Nine long-broken tests repaired rather than left red: `test_get_public_key`
  asserted a pre-SEC1 32-byte key; three tests called `sign_message`, which does
  not exist; the timeout test set `session.timeout`, which `requests` ignores;
  four balance tests asserted Anvil devnet funding against chain 40204 and now
  skip unless the account is actually funded. A suite where nine failures are
  expected noise is a suite nobody reads, which is how seven real ones survived
  a release.

### BREAKING

- Envelopes produced before 0.6.1 (V1 or legacy) can no longer be decrypted.
  Nothing that was ever confidential is lost: legacy envelopes shipped their key
  in public calldata, and V1 envelopes remain readable by anyone who compromises
  the sender's static key. **Re-encrypt.**

## [0.6.0] - 2026-07-26 — DevX Convergence

### Added
- **Federation contract artifact** (`citrate_sdk._generated.contract`): the single source of
  truth for chain addresses, chainId, endpoints, and the entitlement tier vocabulary, vendored
  from the generated `federation-contract.json` and drift-gated (`scripts/sync_contract.py`).
- **Identity spine + embedded wallet** (`citrate_sdk.identity`): OIDC PKCE + SIWE, hardened
  `verify_id_token` (RS256; rejects alg:none / alg-confusion / bad aud/iss / expired / tampered),
  `IdentityClient` (discover / authorize / exchange / refresh / userinfo → capabilities / deploy
  permit / guardians / logout), and smart-account address prediction
  (`predict_wallet_address` / `verify_wallet_address_on_chain`) verified byte-for-byte against
  the on-chain factory — never trusting the authority's `/aa/address`.
- **Entitlement capabilities** (`citrate_sdk.entitlements`): canonical `normalize_tier`
  (unknown → public, never escalates) + capability map (`commercial.kyc` opens transactions,
  not content; no global rank).
- **Inference gateway client** (`citrate_sdk.gateway`): OpenAI-compatible over
  `infer.citrate.ai`, `cgk_` bearer, typed 401/402/429/503, fail-closed without a key.
- **Command line** (`citrate`): `contract`, `wallet predict`, `entitlement`, `gateway` — fixes
  the previously-declared-but-missing `citrate_sdk.cli:main` entry point.
- **`py.typed`** marker so type checkers recognize the package's inline types.

### Notes
- All new crypto uses existing dependencies (`eth_utils`, `cryptography`, `requests`) — no new
  runtime dependencies.
- Cross-language parity: address prediction and capability answers match the JavaScript SDK
  (`@citratenetwork/sdk`) exactly.
