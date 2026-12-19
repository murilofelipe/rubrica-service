"""Casos de uso. Não importam framework, driver de banco nem biblioteca de PDF: só as portas."""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta

from rubrica_service import domain as d
from rubrica_service.ports import EmailSender, PdfTools, Repository, RequestContext, Tx

logger = logging.getLogger(__name__)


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
        logger.info("envelope cancelado cliente=%s", client)
        return envelope

    def erase(self, client: str, external_ref: str) -> int:
        """LGPD: apaga envelopes, PDFs e evidências de um `externalRef` do cliente."""
        with self._repo.transaction() as tx:
            removed = tx.delete_by_external_ref(client, external_ref)
        logger.info("exclusao lgpd cliente=%s removidos=%d", client, removed)
        return removed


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

    def view(self, client: str, token: str) -> SigningView:
        with self._repo.transaction() as tx:
            envelope, signer = self._find(tx, client, d.hash_token(token))
        if signer.status != d.ASSINADO and envelope.effective_status(self._now()) in (
            d.CANCELADO,
            d.EXPIRADO,
        ):
            raise d.Gone("envelope")
        if signer.blocked:
            raise d.Blocked("token bloqueado")
        return SigningView(envelope, signer)

    def original_pdf(self, client: str, token: str) -> bytes:
        view = self.view(client, token)
        with self._repo.transaction() as tx:
            return tx.original_pdf(view.envelope.id)

    def request_code(self, client: str, token: str) -> None:
        token_hash = d.hash_token(token)
        now = self._now()
        with self._repo.transaction() as tx:
            envelope, signer = self._find(tx, client, token_hash, lock=True)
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
            # Dentro da transação: se o envio falhar, o contador de reenvios volta junto.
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
                if signer.failed_attempts >= d.MAX_FAILED_ATTEMPTS:
                    signer.blocked = True
                    failure = d.Blocked("token bloqueado")
                else:
                    failure = d.WrongCredentials("dados não conferem")
                tx.save_signer(signer)  # a falha precisa ser gravada: sai sem erro, levanta depois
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
                finalized = all(s.status == d.ASSINADO for s in envelope.signers)
                if finalized:
                    envelope.status = d.ASSINADO
                    envelope.signed_at = ctx.now
                    final = self._pdf.with_evidence(tx.original_pdf(envelope.id), envelope)
                    envelope.final_sha256 = d.sha256_hex(final)
                    tx.mark_signed(envelope, final)
                result = Accepted(envelope, finalized)
        if failure is not None:
            logger.warning("aceite recusado motivo=%s", failure.code)
            raise failure
        assert result is not None
        logger.info("assinatura registrada finalizado=%s", result.finalized)
        return result
