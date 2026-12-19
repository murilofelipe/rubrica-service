"""Verificação do JWT de serviço (EdDSA, curta duração), no desenho que o `rodata` já usa.

Formato (o mesmo que o Orkaup emite para o `rodata`): cabeçalho `alg: EdDSA`, `typ: JWT`; claims
`iss` (nome do cliente), `aud`, `iat`, `exp` (60 s) e `scope`. Aqui `aud = "rubrica-service"` e
`scope = "rubrica"`. Uma ou mais chaves PÚBLICAS por cliente (rotação). Nunca registra o JWT.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

import jwt

AUDIENCE = "rubrica-service"
REQUIRED_SCOPE = "rubrica"
MAX_TOKEN_LIFETIME_SECONDS = 300  # o cliente emite com 60 s; acima de 5 min é recusado
LEEWAY_SECONDS = 5
_ALGORITHMS = ["EdDSA"]  # lista FIXA: nunca leia o algoritmo do próprio JWT
_PREFIX = "Bearer "


class NotAuthenticated(Exception):
    """Credencial ausente ou inválida (401)."""


class NotAllowed(Exception):
    """Credencial válida, mas sem o escopo exigido (403)."""


def verify_service_token(
    authorization: str | None, public_keys: Mapping[str, Sequence[str]]
) -> str:
    """Devolve o nome do cliente (claim `iss`). Lança NotAuthenticated ou NotAllowed."""
    if not authorization or not authorization.startswith(_PREFIX):
        raise NotAuthenticated("credencial ausente")
    credential = authorization[len(_PREFIX) :]

    # O `iss` é lido SEM verificar, só para escolher a chave; a verificação de verdade vem depois.
    try:
        unverified = jwt.decode(credential, options={"verify_signature": False})
    except jwt.PyJWTError:
        raise NotAuthenticated("credencial malformada") from None
    issuer = unverified.get("iss")
    if not isinstance(issuer, str) or issuer not in public_keys:
        raise NotAuthenticated("emissor desconhecido")

    # Só as chaves do `iss` declarado; a primeira que verificar vale. Todas falhando: mesmo 401.
    for key in public_keys[issuer]:
        try:
            claims = jwt.decode(
                credential,
                key,
                algorithms=_ALGORITHMS,
                audience=AUDIENCE,
                issuer=issuer,
                leeway=LEEWAY_SECONDS,
                options={"require": ["exp", "iat", "iss", "aud"]},
            )
            break
        except jwt.PyJWTError:
            continue
    else:
        raise NotAuthenticated("credencial inválida")

    issued_at, expires_at = claims.get("iat"), claims.get("exp")
    if not isinstance(issued_at, (int, float)) or not isinstance(expires_at, (int, float)):
        raise NotAuthenticated("credencial inválida")
    if expires_at - issued_at > MAX_TOKEN_LIFETIME_SECONDS:
        raise NotAuthenticated("validade acima do máximo")
    if claims.get("scope") != REQUIRED_SCOPE:
        raise NotAllowed("escopo insuficiente")
    return issuer
