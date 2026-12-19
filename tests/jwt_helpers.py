"""Gera JWTs de serviço de teste. Os pares de chaves são criados em memória, nunca em arquivo."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from collections.abc import Iterable

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rubrica_service.adapters.http.service_identity import AUDIENCE, REQUIRED_SCOPE


def sign(
    private_key: Ed25519PrivateKey,
    *,
    iss: str = "cliente-a",
    aud: str = AUDIENCE,
    scope: str = REQUIRED_SCOPE,
    ttl: int = 60,
    iat_offset: int = 0,
    omit: Iterable[str] = (),
) -> str:
    issued_at = int(time.time()) + iat_offset
    claims: dict[str, object] = {
        "iss": iss,
        "aud": aud,
        "scope": scope,
        "iat": issued_at,
        "exp": issued_at + ttl,
    }
    for name in omit:
        claims.pop(name)
    return jwt.encode(claims, private_key, algorithm="EdDSA")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _claims() -> dict[str, object]:
    now = int(time.time())
    return {
        "iss": "cliente-a",
        "aud": AUDIENCE,
        "scope": REQUIRED_SCOPE,
        "iat": now,
        "exp": now + 60,
    }


def forged_hs256_with_public_key(public_pem: str) -> str:
    """Ataque clássico: assinar com HS256 usando a chave PÚBLICA como segredo HMAC."""
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64(json.dumps(_claims()).encode())
    signature = hmac.new(public_pem.encode(), f"{header}.{payload}".encode(), hashlib.sha256)
    return f"{header}.{payload}.{_b64(signature.digest())}"


def forged_alg_none() -> str:
    header = _b64(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    payload = _b64(json.dumps(_claims()).encode())
    return f"{header}.{payload}."
