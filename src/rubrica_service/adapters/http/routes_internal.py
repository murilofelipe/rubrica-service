"""Rotas internas `/v1/...` (JWT de serviço, aplicado no middleware ANTES de ler o corpo)."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, Query, Request, Response

from rubrica_service import domain as d
from rubrica_service.adapters.http.schemas import (
    CreateEnvelopeIn,
    EnvelopeOut,
    HistoryOut,
    envelope_out,
    history_out,
)
from rubrica_service.adapters.http.service_identity import NotAuthenticated
from rubrica_service.use_cases import Envelopes, NewEnvelope

logger = logging.getLogger(__name__)


def require_client(request: Request) -> str:
    """O cliente é autenticado no middleware; aqui só se confirma que ele existe."""
    client = getattr(request.state, "client", None)
    if not isinstance(client, str) or not client:
        raise NotAuthenticated("credencial não verificada")
    return client


def build_internal_router(envelopes: Envelopes) -> APIRouter:
    router = APIRouter(prefix="/v1")

    # Funções `def`: o FastAPI as executa em thread (banco e PDF são bloqueantes).
    @router.post("/envelopes", response_model=EnvelopeOut, status_code=201)
    def create(body: CreateEnvelopeIn, client: str = Depends(require_client)) -> EnvelopeOut:
        created = envelopes.create(
            client,
            NewEnvelope(
                title=body.titulo,
                pdf=body.pdf_bytes(),
                signers=tuple(
                    d.SignerInput(s.nome, s.email, s.celular, s.cpf) for s in body.signatarios
                ),
                validity_days=body.validadeDias,
                external_ref=body.externalRef,
                callback_url=body.callbackUrl,
            ),
        )
        return envelope_out(created.envelope, created.tokens)

    @router.get("/envelopes/{envelope_id}", response_model=EnvelopeOut)
    def get(envelope_id: str, client: str = Depends(require_client)) -> EnvelopeOut:
        return envelope_out(envelopes.get(client, envelope_id))

    @router.get("/envelopes/{envelope_id}/pdf")
    def pdf(envelope_id: str, client: str = Depends(require_client)) -> Response:
        return Response(
            envelopes.final_pdf(client, envelope_id),
            media_type="application/pdf",
            headers={"Content-Disposition": 'attachment; filename="documento-assinado.pdf"'},
        )

    @router.get("/envelopes/{envelope_id}/historico", response_model=HistoryOut)
    def history(envelope_id: str, client: str = Depends(require_client)) -> HistoryOut:
        return history_out(envelopes.history(client, envelope_id))

    @router.post("/envelopes/{envelope_id}/cancelar", response_model=EnvelopeOut)
    def cancel(envelope_id: str, client: str = Depends(require_client)) -> EnvelopeOut:
        return envelope_out(envelopes.cancel(client, envelope_id))

    @router.delete("/envelopes")
    def erase(
        externalRef: str = Query(min_length=1, max_length=200),
        client: str = Depends(require_client),
    ) -> dict[str, int]:
        return {"removidos": envelopes.erase(client, externalRef)}

    return router
