"""First-party dual JWS policy from citrate-pqc/ts/src/jws.ts at 37b956ce.

Only cryptography's RSA and pure ML-DSA-65 providers perform verification.
The pin is a trusted application input. JWKS supplies RSA public keys only.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

# citrate-identity fe8f7b60, src/config.ts TRUSTED_FIRST_PARTY_CLIENT_IDS
# and src/aa/aa-routes.ts AA_PERMIT_CLIENT_IDS.
FIRST_PARTY_AUDIENCES = frozenset(
    {
        "citrate-explorer",
        "citrate-dashboard",
        "citrate-studio",
        "memrizz",
        "citrate-atlas",
        "citrate-dataroom",
        "citrate-buyer-webapp",
        "citrate-comms-web",
        "american-learning-federation",
        "alf-portal-web",
        "citrate-core",
        "citrate-account",
        "core-membership",
        "citrate-radar",
        "citrate-wallet-extension",
        "citrate-gui-native",
    }
)


def _decode(value: Any) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("expected base64url")
    data = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if base64.urlsafe_b64encode(data).rstrip(b"=") != value.encode("ascii"):
        raise ValueError("noncanonical base64url")
    return data


def _kid(value: Any) -> str:
    if (
        not isinstance(value, str)
        or not re.fullmatch(r"[!-~]{1,128}", value)
        or "," in value
        or ":" in value
    ):
        raise ValueError("invalid key identifier")
    return value


def parse_pins(spec: str | None) -> dict[str, bytes]:
    """Parse the build-time pin or two distinct key IDs during a rotation."""
    if not isinstance(spec, str) or not spec.strip() or spec.count(",") > 1:
        raise ValueError("one or two identity pins required")
    keys = {}
    for entry in spec.split(","):
        kid, _, value = entry.strip().partition(":")
        key = _decode(value)
        if _kid(kid) in keys or len(key) != 1952:
            raise ValueError("invalid ML-DSA-65 identity pin")
        keys[kid] = key
    return keys


def _verify_pq(public_key: bytes, signature: bytes, message: bytes) -> bool:
    # Some supported builds lack this backend. Import lazily and refuse the session.
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

    if len(signature) != 3309:
        return False
    try:
        MLDSA65PublicKey.from_public_bytes(public_key).verify(signature, message)
    except InvalidSignature:
        return False
    return True


def verify_signatures(
    token: str,
    detached: str | None,
    pin: str | None,
    jwks: list[dict[str, Any]],
) -> None:
    """Verify both signatures over the same payload. Claims must be checked separately."""
    pins = parse_pins(pin)
    if not isinstance(token, str) or not isinstance(detached, str):
        raise ValueError("missing token pair")
    protected, payload, signature = token.split(".")
    pq_protected, pq_signature = detached.split(".")
    _decode(payload)
    rsa_header = json.loads(_decode(protected).decode("utf-8"))
    pq_header = json.loads(_decode(pq_protected).decode("utf-8"))
    if (
        not isinstance(rsa_header, dict)
        or rsa_header.get("alg") != "RS256"
        or rsa_header.get("typ") != "JWT"
        or {"jwk", "jku", "x5u", "x5c", "crit", "b64", "zip"}.intersection(rsa_header)
    ):
        raise ValueError("invalid RS256 header")
    if (
        not isinstance(pq_header, dict)
        or pq_header.get("alg") != "ML-DSA-65"
        or pq_header.get("typ") != "JWT"
        or set(pq_header) != {"alg", "kid", "typ"}
    ):
        raise ValueError("invalid ML-DSA-65 header")
    pq_key = pins[_kid(pq_header["kid"])]
    kid = _kid(rsa_header["kid"])
    if not isinstance(jwks, list):
        raise ValueError("invalid JWKS")
    (jwk,) = (j for j in jwks if isinstance(j, dict) and j.get("kid") == kid)
    if (
        jwk.get("kty") != "RSA"
        or jwk.get("alg", "RS256") != "RS256"
        or jwk.get("use", "sig") != "sig"
        or {"d", "p", "q", "dp", "dq", "qi", "oth"}.intersection(jwk)
    ):
        raise ValueError("invalid RSA verification key")
    modulus = int.from_bytes(_decode(jwk["n"]), "big")
    if modulus.bit_length() < 3072:
        raise ValueError("RSA public key must have at least 3072 bits")
    public_key = rsa.RSAPublicNumbers(
        int.from_bytes(_decode(jwk["e"]), "big"), modulus
    ).public_key()
    rsa_ok = True
    try:
        public_key.verify(
            _decode(signature),
            f"{protected}.{payload}".encode("ascii"),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
    except InvalidSignature:
        rsa_ok = False
    pq_ok = _verify_pq(
        pq_key, _decode(pq_signature), f"{pq_protected}.{payload}".encode("ascii")
    )
    if not (rsa_ok and pq_ok):
        raise ValueError("invalid dual signature")
