"""ID-token verification (DEVX-S1) — Python parity, using ``cryptography`` (already a dep).

Hardened against the OIDC attack classes: alg:none, alg-confusion (HS*), wrong aud/iss,
expired/not-before, tampered signature, kid mismatch. First-party audiences require dual JWS.
"""
from __future__ import annotations

import base64
import json
import math
import time
from typing import Any, cast

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers

from ._dual import FIRST_PARTY_AUDIENCES, verify_signatures


class IdTokenError(Exception):
    pass


def _b64url_bytes(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _b64url_int(s: str) -> int:
    return int.from_bytes(_b64url_bytes(s), "big")


def _decode(seg: str) -> dict[str, Any]:
    try:
        return cast("dict[str, Any]", json.loads(_b64url_bytes(seg).decode("utf-8")))
    except Exception:
        raise IdTokenError("malformed token segment")


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def verify_id_token(
    token: str,
    issuer: str,
    audience: str,
    jwks: list[dict[str, Any]],
    now_ms: int | None = None,
    clock_tolerance_sec: int = 60,
    nonce: str | None = None,
    *,
    pq_pin: str | None = None,
    citrate_pq_sig: str | None = None,
) -> dict[str, Any]:
    """Verify an OIDC ID token and return its (now-trusted) claims. Raises IdTokenError."""
    dual = pq_pin is not None or citrate_pq_sig is not None or audience in FIRST_PARTY_AUDIENCES
    if not isinstance(token, str):
        raise IdTokenError("missing ID token")
    if dual:
        try:
            verify_signatures(token, citrate_pq_sig, pq_pin, jwks)
        except (ImportError, UnsupportedAlgorithm) as exc:
            raise IdTokenError("ML-DSA-65 provider unavailable, refusing first-party authentication") from exc
        except (ValueError, KeyError, TypeError, OverflowError) as exc:
            raise IdTokenError("trusted PQ pin and valid RS256 and ML-DSA-65 signatures required") from exc
    else:
        _verify_rs256(token, jwks)
    parts = token.split(".")
    payload = _decode(parts[1])
    if not isinstance(payload, dict):
        raise IdTokenError("claims must be an object")
    if dual and (not isinstance(payload.get("sub"), str) or not payload["sub"]):
        raise IdTokenError("missing subject")
    if payload.get("iss") != issuer:
        raise IdTokenError("iss mismatch: {}".format(payload.get("iss")))
    aud = payload.get("aud")
    if dual:
        # Match Core's OIDC audience and authorized-party checks for paired grants.
        if not isinstance(aud, str) and not (isinstance(aud, list) and all(isinstance(a, str) for a in aud)):
            raise IdTokenError("aud must be a string or a list of strings")
        multiple = isinstance(aud, list) and len(aud) > 1
        if (multiple or "azp" in payload) and payload.get("azp") != audience:
            raise IdTokenError("azp mismatch")
    aud_ok = (audience in aud) if isinstance(aud, list) else (aud == audience)
    if not aud_ok:
        raise IdTokenError("aud mismatch")

    now = (now_ms if now_ms is not None else int(time.time() * 1000)) // 1000
    tol = clock_tolerance_sec
    # PBA-L6b-029: exp and iat are REQUIRED numeric claims (OIDC Core 2). The
    # old check ran only when exp happened to be a number, so a token with no
    # exp, or a string or list one, never expired.
    exp = payload.get("exp")
    if not _is_number(exp):
        raise IdTokenError("token has no numeric exp claim")
    if not _is_number(payload.get("iat")):
        raise IdTokenError("token has no numeric iat claim")
    if cast(float, payload["iat"]) > now + tol:
        raise IdTokenError("token issued in the future (iat)")
    if now > cast(float, exp) + tol:
        raise IdTokenError("token expired")
    nbf = payload.get("nbf")
    if nbf is not None and not _is_number(nbf):
        raise IdTokenError("invalid nbf")
    if isinstance(nbf, (int, float)) and now + tol < nbf:
        raise IdTokenError("token not yet valid")
    if nonce is not None and payload.get("nonce") != nonce:
        raise IdTokenError("nonce mismatch")
    return payload


def _verify_rs256(token: str, jwks: list[dict[str, Any]]) -> None:
    """Ordinary third-party OIDC without a configured PQ pin."""
    parts = token.split(".")
    if len(parts) != 3:
        raise IdTokenError("token must have three segments")
    header = _decode(parts[0])
    if header.get("alg") != "RS256":  # rejects alg:none and alg-confusion
        raise IdTokenError("unsupported or unsafe alg: {!r} (only RS256 accepted)".format(header.get("alg")))
    if not parts[2]:
        raise IdTokenError("empty signature")
    # PBA-L6b-029: an access token (``at+jwt``, RFC 9068) or logout token
    # (``logout+jwt``) signed by the same key for the same audience must not
    # pass as an ID token. ID tokens carry no typ or ``JWT``.
    typ = header.get("typ")
    if typ is not None and (not isinstance(typ, str) or typ.upper() != "JWT"):
        raise IdTokenError(f"unexpected token typ: {typ!r} (an ID token has typ JWT or none)")

    kid = header.get("kid")
    rsa_keys = [k for k in jwks if k.get("kty") == "RSA" and k.get("n") and k.get("e")]
    if kid:
        jwk = next((k for k in rsa_keys if k.get("kid") == kid), None)
    else:
        jwk = rsa_keys[0] if len(rsa_keys) == 1 else None
    if jwk is None:
        raise IdTokenError(("no RSA JWK for kid " + str(kid)) if kid else "ambiguous or missing RSA JWK")

    pub = RSAPublicNumbers(e=_b64url_int(jwk["e"]), n=_b64url_int(jwk["n"])).public_key()
    signing_input = (parts[0] + "." + parts[1]).encode("ascii")
    try:
        pub.verify(_b64url_bytes(parts[2]), signing_input, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        raise IdTokenError("signature verification failed")
