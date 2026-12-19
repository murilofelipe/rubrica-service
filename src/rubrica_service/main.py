"""Composição da aplicação: instancia adaptadores e injeta nas portas. Sem regra de negócio."""

from __future__ import annotations

import logging
import sys
from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response

from rubrica_service import domain as d
from rubrica_service.adapters.aes_cipher import AesGcmCipher
from rubrica_service.adapters.email_provider import EmailProviderSender
from rubrica_service.adapters.http.rate_limit import RateLimiter
from rubrica_service.adapters.http.routes_assinaturas import build_signing_router
from rubrica_service.adapters.http.routes_internal import build_internal_router
from rubrica_service.adapters.http.service_identity import (
    NotAllowed,
    NotAuthenticated,
    verify_service_token,
)
from rubrica_service.adapters.http_callback import HttpCallbackNotifier
from rubrica_service.adapters.migrations import apply_migrations
from rubrica_service.adapters.pdf_tools import PypdfReportlabTools
from rubrica_service.adapters.postgres_repository import PostgresRepository
from rubrica_service.config import Settings
from rubrica_service.ports import CallbackNotifier, EmailSender
from rubrica_service.use_cases import Envelopes, Signing

_METHODS_WITH_BODY = {"POST", "PUT", "PATCH"}
_INTERNAL_PREFIX = "/v1/"  # toda rota interna vive sob /v1/ e exige JWT
_SIGNING_PREFIX = "/v1/assinaturas/"
_SIGNING_MAX_BODY = (
    8192  # só JSON pequeno (código, nome, CPF, evidência); o PDF vai em /v1/envelopes
)

logger = logging.getLogger(__name__)


def _configure_logging() -> None:
    root = logging.getLogger("rubrica_service")
    root.setLevel(logging.INFO)
    if not root.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
        root.addHandler(handler)


def _error(status: int, error: str, motivo: str | None = None, **headers: str) -> JSONResponse:
    body = {"error": error} if motivo is None else {"error": error, "motivo": motivo}
    return JSONResponse(status_code=status, content=body, headers=headers or None)


def _refuse(status: int, reason: str, error: str) -> JSONResponse:
    # Só status e um código fixo de motivo: nada controlado por quem chama entra no log.
    logger.warning("recusada status=%s motivo=%s", status, reason)
    return _error(status, error)


def create_app(
    settings: Settings | None = None,
    *,
    email: EmailSender | None = None,
    callback: CallbackNotifier | None = None,
) -> FastAPI:
    _configure_logging()
    settings = settings or Settings.from_env()
    settings.validate_for_boot()
    apply_migrations(settings.database_url)  # falha aqui = boot recusado

    cipher = AesGcmCipher(settings.pdf_encryption_key)
    repo = PostgresRepository(settings.database_url, cipher)
    pdf_tools = PypdfReportlabTools()
    secrets_by_client = dict(settings.callback_secrets)
    callback = callback or HttpCallbackNotifier(secrets_by_client)
    if email is None:
        if not settings.email_provider_url:  # só chega aqui em local/teste (ver validate_for_boot)
            logger.warning("EMAIL_PROVIDER_SERVICE_URL ausente: envio de código fica indisponível")
        email = EmailProviderSender(
            settings.email_provider_url,
            settings.email_provider_token,
            settings.email_from,
            settings.email_from_name,
        )
    public_keys = dict(settings.service_public_keys)
    limiter = RateLimiter()
    envelopes = Envelopes(repo, pdf_tools, frozenset(secrets_by_client))
    signing = Signing(repo, pdf_tools, email)

    # Sem /docs, /redoc nem /openapi.json: nenhuma superfície extra.
    app = FastAPI(title="rubrica-service", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings

    @app.middleware("http")
    async def guard(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        """ANTES de ler o corpo: enquadramento (411/413) e autenticação de toda rota /v1."""
        path = request.url.path
        if request.method in _METHODS_WITH_BODY:
            if "transfer-encoding" in request.headers:
                return _refuse(411, "transfer-encoding", "Content-Length obrigatório")
            length = request.headers.get("content-length")
            if length is None or not (length.isascii() and length.isdigit()):
                return _refuse(411, "content-length", "Content-Length obrigatório")
            limit = (
                min(_SIGNING_MAX_BODY, settings.max_body_bytes)
                if path.startswith(_SIGNING_PREFIX)
                else settings.max_body_bytes
            )
            if int(length) > limit:
                return _refuse(413, "corpo-grande", "corpo grande demais")
        if path.startswith(_INTERNAL_PREFIX):
            try:
                request.state.client = verify_service_token(
                    request.headers.get("authorization"), public_keys
                )
            except NotAuthenticated:
                logger.warning("recusada status=401 motivo=credencial")
                return _error(401, "não autorizado", **{"WWW-Authenticate": "Bearer"})
            except NotAllowed:
                logger.warning("recusada status=403 motivo=escopo")
                return _error(403, "escopo insuficiente")
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.exception_handler(d.DomainError)
    async def domain_error(request: Request, exc: Exception) -> Response:
        assert isinstance(exc, d.DomainError)
        headers = {"Retry-After": "60"} if isinstance(exc, d.TooManyRequests) else {}
        return _error(exc.status, exc.code, str(exc), **headers)

    @app.exception_handler(RequestValidationError)
    async def invalid_payload(request: Request, exc: Exception) -> Response:
        assert isinstance(exc, RequestValidationError)
        # Só os LOCAIS dos erros: o valor recebido (PDF, e-mail, CPF) nunca é ecoado.
        fields = [
            "body.<campo não permitido>"
            if error["type"] == "extra_forbidden"
            else ".".join(str(part) for part in error["loc"])
            for error in exc.errors()
        ]
        return JSONResponse(
            status_code=422, content={"error": "payload inválido", "campos": fields}
        )

    @app.exception_handler(Exception)
    async def unexpected(request: Request, exc: Exception) -> Response:
        logger.error("erro interno tipo=%s", type(exc).__name__)  # sem stack nem mensagem
        return _error(500, "erro interno")

    app.include_router(build_internal_router(envelopes))
    app.include_router(build_signing_router(signing, callback, limiter))

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    return app
