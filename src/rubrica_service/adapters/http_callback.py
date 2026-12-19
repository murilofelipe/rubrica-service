"""Callback ao cliente quando o envelope é assinado: POST com HMAC-SHA256 do corpo.

O corpo leva só `envelopeId` e `status`; o cliente relê `GET /v1/envelopes/{id}` antes de confiar.
Melhor esforço (uma tentativa, 5 s): a falha é registrada e o cliente ainda pode consultar.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging

import httpx

from rubrica_service.domain import Envelope

logger = logging.getLogger(__name__)

SIGNATURE_HEADER = "X-Rubrica-Signature"


def sign_body(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


class HttpCallbackNotifier:
    def __init__(self, secrets: dict[str, str]) -> None:
        self._secrets = secrets

    def notify(self, envelope: Envelope) -> None:
        secret = self._secrets.get(envelope.client)
        if not envelope.callback_url or not secret:
            return
        body = json.dumps(
            {"envelopeId": envelope.id, "status": envelope.status}, separators=(",", ":")
        ).encode()
        try:
            response = httpx.post(
                envelope.callback_url,
                content=body,
                headers={
                    "Content-Type": "application/json",
                    SIGNATURE_HEADER: sign_body(secret, body),
                },
                timeout=5.0,
                follow_redirects=False,
            )
            logger.info("callback status_http=%d", response.status_code)
        except httpx.HTTPError:
            logger.warning("callback falhou")  # sem URL nem exceção: a URL pode ter dado do cliente
