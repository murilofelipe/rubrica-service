"""Casos de uso. Não importam framework, driver de banco nem biblioteca de PDF: só as portas."""

from __future__ import annotations

import logging
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

from rubrica_service import domain as d
from rubrica_service.ports import EmailSender, PdfTools, Repository, RequestContext, Tx

logger = logging.getLogger(__name__)

# Esperas (s) entre as três tentativas de enviar a cópia assinada.
SIGNED_COPY_RETRY_WAITS = (5, 30)


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _uuid(value: str) -> str:
    try:
        return str(uuid.UUID(value))
    except ValueError:
        raise d.NotFound("envelope") from None


@dataclass(frozen=True)
class NewEnvelope:
    title: str
    pdf: bytes
    signers: tuple[d.SignerInput, ...]
    validity_days: int
    external_ref: str | None = None
    callback_url: str | None = None


@dataclass(frozen=True)
class History:
    events: list[d.Event]
    broken_at: int | None  # seq do primeiro evento inconsistente; None = cadeia íntegra


@dataclass(frozen=True)
class Created:
    envelope: d.Envelope
    tokens: dict[str, str]  # id do signatário -> token em claro (única vez em que existe)


class Envelopes:
    """Rotas internas: o cliente (`iss` do JWT) só enxerga o que ele mesmo criou."""

    def __init__(
        self,
        repo: Repository,
        pdf_tools: PdfTools,
        callback_clients: frozenset[str],
        now: Callable[[], datetime] = _utcnow,
    ) -> None:
        self._repo = repo
        self._pdf = pdf_tools
        self._callback_clients = callback_clients
        self._now = now

    def create(self, client: str, data: NewEnvelope) -> Created:
        if len(data.pdf) > d.MAX_PDF_BYTES:
            raise d.InvalidRequest("PDF grande demais")
        if not 1 <= len(data.signers) <= d.MAX_SIGNERS:
            raise d.InvalidRequest("número de signatários inválido")
        if len({s.email.casefold() for s in data.signers}) != len(data.signers):
            raise d.InvalidRequest("e-mail repetido entre signatários")
        if data.callback_url and client not in self._callback_clients:
            raise d.InvalidRequest("cliente sem segredo de callback configurado")
        pages = self._pdf.inspect(data.pdf)
        if pages > d.MAX_PDF_PAGES:
            raise d.InvalidRequest("PDF com páginas demais")
        now = self._now()
        envelope_id = str(uuid.uuid4())
        tokens: dict[str, str] = {}
        signers: list[d.Signer] = []
        for position, item in enumerate(data.signers, start=1):
            signer_id = str(uuid.uuid4())
            tokens[signer_id] = d.new_token()
            signers.append(
                d.Signer(
                    id=signer_id,
                    position=position,
                    name=item.name,
                    email=item.email,
                    phone=item.phone,
                    cpf=item.cpf,
                )
            )
        envelope = d.Envelope(
            id=envelope_id,
            client=client,
            title=data.title,
            status=d.PENDENTE,
            external_ref=data.external_ref,
            callback_url=data.callback_url,
            original_sha256=d.sha256_hex(data.pdf),
            final_sha256=None,
            created_at=now,
            expires_at=now + timedelta(days=data.validity_days),
            signed_at=None,
            signers=signers,
        )
        with self._repo.transaction() as tx:
            if data.external_ref and tx.external_ref_in_use(client, data.external_ref):
                raise d.Conflict("externalRef já usado por um envelope ativo")
            hashes = {s.id: d.hash_token(tokens[s.id]) for s in signers}
            tx.add_envelope(envelope, data.pdf, hashes)
            tx.append_event(
                d.NewEvent(
                    envelope_id,
                    client,
                    "CRIADO",
                    now,
                    client,
                    data={
                        "sha256Original": envelope.original_sha256,
                        "signatarios": len(signers),
                        "expiraEm": envelope.expires_at.isoformat(),
                    },
                    personal={
                        "signatarios": [
                            {"id": s.id, "nome": s.name, "email": s.email} for s in signers
                        ]
                    },
                )
            )
        logger.info(
            "envelope criado cliente=%s signatarios=%d paginas=%d", client, len(signers), pages
        )
        return Created(envelope, tokens)

    def get(self, client: str, envelope_id: str) -> d.Envelope:
        envelope_id = _uuid(envelope_id)
        with self._repo.transaction() as tx:
            envelope = tx.get_envelope(envelope_id, client)
        if envelope is None:
            raise d.NotFound("envelope")
        return replace(envelope, status=envelope.effective_status(self._now()))

    def final_pdf(self, client: str, envelope_id: str) -> bytes:
        envelope_id = _uuid(envelope_id)
        with self._repo.transaction() as tx:
            envelope = tx.get_envelope(envelope_id, client)
            if envelope is None:
                raise d.NotFound("envelope")
            pdf = tx.final_pdf(envelope_id)
            if envelope.status != d.ASSINADO or pdf is None:
                raise d.NotReady("envelope")
            tx.append_event(
                d.NewEvent(
                    envelope_id, client, "PDF_BAIXADO", self._now(), client, data={"pdf": "final"}
                )
            )
        return pdf

    def cancel(self, client: str, envelope_id: str) -> d.Envelope:
        envelope_id = _uuid(envelope_id)
        with self._repo.transaction() as tx:
            envelope = tx.get_envelope(envelope_id, client, lock=True)
            if envelope is None:
                raise d.NotFound("envelope")
            if envelope.status == d.ASSINADO:
                raise d.Conflict("envelope já assinado")
            if envelope.status != d.CANCELADO:
                tx.cancel(envelope_id)
                envelope.status = d.CANCELADO
                tx.append_event(d.NewEvent(envelope_id, client, "CANCELADO", self._now(), client))
        logger.info("envelope cancelado cliente=%s", client)
        return envelope

    def erase(self, client: str, external_ref: str) -> int:
        """LGPD: apaga envelopes, PDFs e evidências de um `externalRef` do cliente."""
        with self._repo.transaction() as tx:
            # Apaga o envelope e a chave dele (crypto-shredding). O histórico fica, e a exclusão
            # entra nele como um evento novo: nada é reescrito.
            removed = tx.delete_by_external_ref(client, external_ref)
            for envelope_id in removed:
                tx.append_event(
                    d.NewEvent(
                        envelope_id,
                        client,
                        "EXCLUIDO_LGPD",
                        self._now(),
                        client,
                        data={"motivo": "exclusão solicitada pelo controlador"},
                    )
                )
        logger.info("exclusao lgpd cliente=%s removidos=%d", client, len(removed))
        return len(removed)

    def history(self, client: str, envelope_id: str) -> History:
        """Histórico e verificação da cadeia. Continua disponível depois da exclusão LGPD."""
        envelope_id = _uuid(envelope_id)
        with self._repo.transaction() as tx:
            events = tx.list_events(envelope_id, client)
        if not events:
            raise d.NotFound("envelope")
        return History(events, d.verify_chain(events))


@dataclass(frozen=True)
class SigningView:
    envelope: d.Envelope
    signer: d.Signer


@dataclass(frozen=True)
class Accepted:
    envelope: d.Envelope
    finalized: bool


class Signing:
    """Rotas `/v1/assinaturas/{token}`: o backend do integrador opera em nome do signatário.

    O token continua sendo do signatário, mas só vale para o cliente que criou o envelope: de
    outro cliente é 404 (igual a token inexistente).
    """

    def __init__(
        self,
        repo: Repository,
        pdf_tools: PdfTools,
        email: EmailSender,
        now: Callable[[], datetime] = _utcnow,
    ) -> None:
        self._repo = repo
        self._pdf = pdf_tools
        self._email = email
        self._now = now

    @staticmethod
    def _find(
        tx: Tx, client: str, token_hash: str, lock: bool = False
    ) -> tuple[d.Envelope, d.Signer]:
        found = tx.find_signer(token_hash, lock=lock)
        if found is None or found[0].client != client:
            raise d.NotFound("token")
        return found

    def _usable(self, envelope: d.Envelope, signer: d.Signer) -> None:
        if envelope.effective_status(self._now()) in (d.CANCELADO, d.EXPIRADO):
            raise d.Gone("envelope")
        if signer.status == d.ASSINADO:
            raise d.Conflict("já assinado")
        if signer.blocked:
            raise d.Blocked("token bloqueado")

    @staticmethod
    def _event(
        tx: Tx,
        ctx: RequestContext,
        envelope: d.Envelope,
        signer: d.Signer,
        type_: str,
        data: dict[str, Any] | None = None,
        personal: dict[str, Any] | None = None,
    ) -> d.Event:
        """Evento do signatário, com a evidência de rede repassada pelo integrador (cifrada)."""
        return tx.append_event(
            d.NewEvent(
                envelope.id,
                envelope.client,
                type_,
                ctx.now,
                ctx.client,
                signer.id,
                data or {},
                {"ip": ctx.ip, "userAgent": ctx.user_agent, **(personal or {})},
            )
        )

    def view(self, token: str, ctx: RequestContext) -> SigningView:
        with self._repo.transaction() as tx:
            envelope, signer = self._find(tx, ctx.client, d.hash_token(token))
            if signer.status != d.ASSINADO and envelope.effective_status(ctx.now) in (
                d.CANCELADO,
                d.EXPIRADO,
            ):
                raise d.Gone("envelope")
            if signer.blocked:
                raise d.Blocked("token bloqueado")
            self._event(tx, ctx, envelope, signer, "LINK_ABERTO")
        return SigningView(envelope, signer)

    def original_pdf(self, token: str, ctx: RequestContext) -> bytes:
        with self._repo.transaction() as tx:
            envelope, signer = self._find(tx, ctx.client, d.hash_token(token))
            if signer.status != d.ASSINADO and envelope.effective_status(ctx.now) in (
                d.CANCELADO,
                d.EXPIRADO,
            ):
                raise d.Gone("envelope")
            if signer.blocked:
                raise d.Blocked("token bloqueado")
            self._event(tx, ctx, envelope, signer, "PDF_BAIXADO", {"pdf": "original"})
            return tx.original_pdf(envelope.id)

    def request_code(self, token: str, ctx: RequestContext) -> None:
        token_hash = d.hash_token(token)
        now = ctx.now
        with self._repo.transaction() as tx:
            envelope, signer = self._find(tx, ctx.client, token_hash, lock=True)
            self._usable(envelope, signer)
            if signer.otp_sends >= d.OTP_MAX_SENDS:
                raise d.TooManyRequests("limite de envios do código")
            if signer.otp_last_sent_at and (now - signer.otp_last_sent_at) < timedelta(
                seconds=d.OTP_MIN_INTERVAL_SECONDS
            ):
                raise d.TooManyRequests("aguarde para pedir outro código")
            code = d.new_code()
            signer.otp_hash = d.hash_code(code, token_hash)
            signer.otp_expires_at = now + timedelta(seconds=d.OTP_TTL_SECONDS)
            signer.otp_sends += 1
            signer.otp_last_sent_at = now
            tx.save_signer(signer)
            self._event(tx, ctx, envelope, signer, "CODIGO_ENVIADO", {"envio": signer.otp_sends})
            # Dentro da transação: se o envio falhar, o contador e o evento voltam junto.
            self._email.send_code(signer.email, code, envelope.title)
        logger.info("codigo enviado envio=%d", signer.otp_sends)

    def accept(
        self, token: str, code: str, name: str, cpf: str | None, ctx: RequestContext
    ) -> Accepted:
        token_hash = d.hash_token(token)
        failure: d.DomainError | None = None
        result: Accepted | None = None
        with self._repo.transaction() as tx:
            # trava o envelope: assinam em série
            envelope, signer = self._find(tx, ctx.client, token_hash, lock=True)
            self._usable(envelope, signer)
            if (
                signer.otp_hash is None
                or signer.otp_expires_at is None
                or signer.otp_expires_at <= ctx.now
            ):
                # Código ausente ou vencido não é palpite: não conta como erro.
                raise d.WrongCredentials("código expirado ou não solicitado")
            code_ok = d.same(d.hash_code(code, token_hash), signer.otp_hash)
            name_ok = d.normalize_name(name) == d.normalize_name(signer.name)
            cpf_ok = signer.cpf is None or (cpf is not None and d.same(cpf, signer.cpf))
            if not (code_ok and name_ok and cpf_ok):
                signer.failed_attempts += 1
                tx.save_signer(signer)  # a falha precisa ser gravada: sai sem erro, levanta depois
                # Não diz qual dos três falhou (nem o código, o nome ou o CPF digitado entram).
                attempt = {"tentativa": signer.failed_attempts}
                self._event(tx, ctx, envelope, signer, "CODIGO_ERRADO", attempt)
                if signer.failed_attempts >= d.MAX_FAILED_ATTEMPTS:
                    signer.blocked = True
                    tx.save_signer(signer)
                    self._event(tx, ctx, envelope, signer, "BLOQUEADO", attempt)
                    failure = d.Blocked("token bloqueado")
                else:
                    failure = d.WrongCredentials("dados não conferem")
            else:
                signer.status = d.ASSINADO
                signer.signed_at = ctx.now
                signer.ip = ctx.ip
                signer.user_agent = ctx.user_agent
                signer.attested_by = ctx.client
                signer.method = d.METHOD_EMAIL_OTP
                signer.accept_text_version = d.ACCEPT_TEXT_VERSION
                signer.signed_name = name.strip()[:200]
                signer.otp_hash = None
                signer.otp_expires_at = None
                tx.save_signer(signer)
                self._event(
                    tx,
                    ctx,
                    envelope,
                    signer,
                    "ASSINADO_POR",
                    {
                        "metodo": d.METHOD_EMAIL_OTP,
                        "versaoTextoAceite": d.ACCEPT_TEXT_VERSION,
                        "sha256Documento": envelope.original_sha256,
                    },
                    {"nomeDigitado": signer.signed_name},
                )
                finalized = all(s.status == d.ASSINADO for s in envelope.signers)
                if finalized:
                    envelope.status = d.ASSINADO
                    envelope.signed_at = ctx.now
                    # A página de evidências resume o histórico até a última assinatura (o
                    # CONCLUIDO guarda o hash do PDF final, que só existe depois dela).
                    history = tx.list_events(envelope.id, envelope.client)
                    final = self._pdf.with_evidence(tx.original_pdf(envelope.id), envelope, history)
                    envelope.final_sha256 = d.sha256_hex(final)
                    tx.mark_signed(envelope, final)
                    tx.append_event(
                        d.NewEvent(
                            envelope.id,
                            envelope.client,
                            "CONCLUIDO",
                            ctx.now,
                            d.SYSTEM_ACTOR,
                            data={"sha256Final": envelope.final_sha256},
                        )
                    )
                result = Accepted(envelope, finalized)
        if failure is not None:
            logger.warning("aceite recusado motivo=%s", failure.code)
            raise failure
        assert result is not None
        logger.info("assinatura registrada finalizado=%s", result.finalized)
        return result

    def send_signed_copies(self, client: str, envelope_id: str) -> None:
        """Manda a cada signatário a confirmação com o PDF final anexo. Roda depois da resposta
        do último aceite: falha de e-mail nunca desfaz nem atrasa a assinatura."""
        with self._repo.transaction() as tx:
            envelope = tx.get_envelope(envelope_id, client)
            pdf = None if envelope is None else tx.final_pdf(envelope_id)
        # Sem PDF não há o que mandar (ex.: exclusão LGPD entre o aceite e este envio).
        if envelope is None or envelope.status != d.ASSINADO or pdf is None:
            return
        sha256 = d.sha256_hex(pdf)
        sent = failed = 0
        for signer in envelope.signers:
            assert signer.signed_at is not None
            # ponytail: as tentativas vivem em memória e um reinício as perde; o próximo passo é
            # uma fila no banco.
            for wait in (*SIGNED_COPY_RETRY_WAITS, None):
                try:
                    self._email.send_signed(
                        signer.email,
                        signer.name,
                        envelope.title,
                        signer.signed_at,
                        sha256,
                        pdf,
                        # Mesma chave nas repetições: o provedor não duplica o e-mail.
                        f"{envelope.id}:{signer.id}",
                    )
                except d.EmailUnavailable:
                    if wait is None:
                        failed += 1
                    else:
                        time.sleep(wait)
                else:
                    sent += 1
                    break
        logger.info("copia assinada enviados=%d falhas=%d", sent, failed)
