"""E-mails pelo `email-provider-services` (HTTP interno, `POST /internal/emails/send`): o código
de verificação e a cópia assinada do documento.

O contrato é o da seção 3.6 do documento central do ecossistema. Código, dados do signatário e PDF
vão só no corpo da chamada: nunca em log nem em mensagem de erro.
"""

from __future__ import annotations

import base64
import logging
from datetime import UTC, datetime
from html import escape
from typing import Any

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
        self._post(to, "Seu código de verificação", html, "codigo_assinatura", timeout=10.0)

    def send_signed(
        self,
        to: str,
        name: str,
        title: str,
        signed_at: datetime,
        sha256: str,
        pdf: bytes,
        idempotency_key: str,
    ) -> None:
        when = signed_at.astimezone(UTC).strftime("%d/%m/%Y às %H:%M (UTC)")
        html = (
            f"<p>Olá, {escape(name)}.</p>"
            f"<p>Sua assinatura em <strong>{escape(title)}</strong> foi registrada em {when}.</p>"
            "<p>O documento assinado, com a página de evidências, segue em anexo. Guarde-o.</p>"
            f"<p>SHA-256 do arquivo: <code>{escape(sha256)}</code></p>"
            "<p>Se você não reconhece esta assinatura, avise quem enviou o documento.</p>"
        )
        self._post(
            to,
            # Sem quebra de linha no assunto (cabeçalho) e dentro do limite do provedor.
            f"Documento assinado: {' '.join(title.split())[:200]}",
            html,
            "documento_assinado",
            timeout=60.0,
            attachments=[
                {
                    "filename": "documento-assinado.pdf",
                    "content": base64.b64encode(pdf).decode("ascii"),
                }
            ],
            idempotency_key=idempotency_key,
        )

    def _post(
        self, to: str, subject: str, html: str, tag: str, *, timeout: float, **extra: Any
    ) -> None:
        try:
            response = httpx.post(
                self._url,
                headers={"Authorization": f"Bearer {self._token}"},
                json={
                    "client": CLIENT_NAME,
                    "to": to,
                    "subject": subject,
                    "html": html,
                    "from_email": self._from_email,
                    "from_name": self._from_name,
                    "tags": [{"name": "tipo", "value": tag}],
                    **extra,
                },
                timeout=timeout,
            )
            # O provedor responde 202 mesmo quando falha; o resultado real vem em `status`.
            ok = response.is_success and response.json().get("status") == "sent"
        except (httpx.HTTPError, ValueError):
            ok = False
        if not ok:
            logger.warning("email provider recusou ou ficou fora do ar")
            raise EmailUnavailable("envio de e-mail indisponível")
