"""Envio do código pelo `email-provider-services` (HTTP interno, `POST /internal/emails/send`).

O contrato é o da seção 3.6 do documento central do ecossistema. O código vai só no corpo da
chamada: nunca em log nem em mensagem de erro.
"""

from __future__ import annotations

import logging
from html import escape

import httpx

from rubrica_service.domain import OTP_TTL_SECONDS, EmailUnavailable

logger = logging.getLogger(__name__)

CLIENT_NAME = "rubrica-service"


class EmailProviderSender:
    def __init__(self, base_url: str, token: str, from_email: str, from_name: str) -> None:
        self._url = f"{base_url}/internal/emails/send"
        self._token = token
        self._from_email = from_email
        self._from_name = from_name

    def send_code(self, to: str, code: str, title: str) -> None:
        minutes = OTP_TTL_SECONDS // 60
        html = (
            f"<p>Seu código para assinar <strong>{escape(title)}</strong> é:</p>"
            f'<p style="font-size:28px;letter-spacing:4px"><strong>{escape(code)}</strong></p>'
            f"<p>Ele vale por {minutes} minutos. Se você não pediu, ignore este e-mail.</p>"
        )
        try:
            response = httpx.post(
                self._url,
                headers={"Authorization": f"Bearer {self._token}"},
                json={
                    "client": CLIENT_NAME,
                    "to": to,
                    "subject": "Seu código de verificação",
                    "html": html,
                    "from_email": self._from_email,
                    "from_name": self._from_name,
                    "tags": [{"name": "tipo", "value": "codigo_assinatura"}],
                },
                timeout=10.0,
            )
            # O provedor responde 202 mesmo quando falha; o resultado real vem em `status`.
            ok = response.is_success and response.json().get("status") == "sent"
        except (httpx.HTTPError, ValueError):
            ok = False
        if not ok:
            logger.warning("email provider recusou ou ficou fora do ar")
            raise EmailUnavailable("envio de e-mail indisponível")
