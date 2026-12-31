"""Rotas `/v1/assinaturas/{token}`: o backend do integrador opera em nome do signatário.

JWT de serviço (middleware, antes do corpo). A evidência de rede (IP e user-agent do signatário)
vem do integrador: no corpo (`evidencia`) nos POST e nos cabeçalhos `X-Evidencia-Ip` e
`X-Evidencia-User-Agent` no GET.
"""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, BackgroundTasks, Depends, Header, Response
from pydantic import ValidationError

from rubrica_service import domain as d
from rubrica_service.adapters.http.rate_limit import RateLimiter
from rubrica_service.adapters.http.routes_internal import require_client
from rubrica_service.adapters.http.schemas import (
    AcceptIn,
    CodeIn,
    EvidenciaIn,
    SigningViewOut,
    signing_view_out,
)
from rubrica_service.ports import CallbackNotifier, RequestContext
from rubrica_service.use_cases import Signing


def evidence_headers(
    x_evidencia_ip: str | None = Header(default=None),
    x_evidencia_user_agent: str | None = Header(default=None),
) -> EvidenciaIn:
    try:
        return EvidenciaIn(ip=x_evidencia_ip or "", userAgent=x_evidencia_user_agent or "")
    except ValidationError:
        # Sem eco do valor recebido.
        raise d.InvalidRequest("evidência ausente ou inválida") from None


def build_signing_router(
    signing: Signing, callback: CallbackNotifier, limiter: RateLimiter
) -> APIRouter:
    router = APIRouter(prefix="/v1/assinaturas")

    def throttle(token: str, action: str, limit: int, window: float) -> None:
        # Chave pelo hash do token: nada que o integrador mandou fica guardado em memória.
        if not limiter.allow(f"tok:{action}:{d.hash_token(token)}", limit, window):
            raise d.TooManyRequests("muitas tentativas, aguarde um pouco")

    def context(client: str, evidence: EvidenciaIn) -> RequestContext:
        return RequestContext(
            client=client,
            ip=evidence.ip,
            user_agent=evidence.userAgent,
            now=datetime.now(UTC),
        )

    @router.get("/{token}", response_model=SigningViewOut)
    def view(
        token: str,
        client: str = Depends(require_client),
        evidence: EvidenciaIn = Depends(evidence_headers),
    ) -> SigningViewOut:
        throttle(token, "view", 60, 60)
        found = signing.view(token, context(client, evidence))
        return signing_view_out(found.envelope, found.signer)

    @router.get("/{token}/pdf")
    def pdf(
        token: str,
        client: str = Depends(require_client),
        evidence: EvidenciaIn = Depends(evidence_headers),
    ) -> Response:
        throttle(token, "pdf", 30, 60)
        return Response(
            signing.original_pdf(token, context(client, evidence)),
            media_type="application/pdf",
            headers={"Content-Disposition": 'inline; filename="documento.pdf"'},
        )

    @router.post("/{token}/codigo", status_code=202)
    def code(token: str, body: CodeIn, client: str = Depends(require_client)) -> dict[str, str]:
        throttle(token, "codigo", 10, 60)
        signing.request_code(token, context(client, body.evidencia))
        return {"status": "enviado"}

    @router.post("/{token}/aceite")
    def accept(
        token: str,
        body: AcceptIn,
        background: BackgroundTasks,
        client: str = Depends(require_client),
    ) -> dict[str, str]:
        throttle(token, "aceite", 10, 60)
        result = signing.accept(
            token, body.codigo, body.nome, body.cpf, context(client, body.evidencia)
        )
        if result.finalized:
            background.add_task(callback.notify, result.envelope)
            background.add_task(signing.send_signed_copies, client, result.envelope.id)
        return {"status": "assinado"}

    return router
