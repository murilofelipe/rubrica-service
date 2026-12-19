"""Contratos HTTP (Pydantic, `extra="forbid"`). Sem regra de negócio além do formato."""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
from datetime import datetime
from typing import Annotated, Any
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from rubrica_service import domain as d
from rubrica_service.use_cases import History

_EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$")
_PHONE = re.compile(r"^\+?\d{10,15}$")

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=120)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SignerIn(_Strict):
    nome: Name
    email: str = Field(max_length=254)
    celular: str | None = None
    cpf: str | None = None

    @field_validator("email")
    @classmethod
    def _email(cls, v: str) -> str:
        v = v.strip()
        if not _EMAIL.fullmatch(v):
            raise ValueError("e-mail inválido")
        return v

    @field_validator("celular")
    @classmethod
    def _phone(cls, v: str | None) -> str | None:
        if v is None:
            return None
        digits = re.sub(r"[\s().-]", "", v)
        if not _PHONE.fullmatch(digits):
            raise ValueError("celular inválido")
        return digits

    @field_validator("cpf")
    @classmethod
    def _cpf(cls, v: str | None) -> str | None:
        if v is None:
            return None
        digits = re.sub(r"[.\-\s]", "", v)
        if not d.valid_cpf(digits):
            raise ValueError("CPF inválido")
        return digits


class CreateEnvelopeIn(_Strict):
    titulo: str = Field(min_length=1, max_length=200)
    pdfBase64: str = Field(min_length=8)
    signatarios: list[SignerIn] = Field(min_length=1, max_length=d.MAX_SIGNERS)
    validadeDias: int = Field(default=30, ge=1, le=365)
    externalRef: str | None = Field(default=None, min_length=1, max_length=200)
    callbackUrl: str | None = Field(default=None, max_length=500)

    @field_validator("callbackUrl")
    @classmethod
    def _callback(cls, v: str | None) -> str | None:
        if v is None:
            return None
        parts = urlsplit(v)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username:
            raise ValueError("callbackUrl deve ser http(s) sem credenciais")
        return v

    def pdf_bytes(self) -> bytes:
        try:
            return base64.b64decode(self.pdfBase64, validate=True)
        except (binascii.Error, ValueError):
            raise d.InvalidRequest("pdfBase64 inválido") from None


class EvidenceOut(_Strict):
    assinadoEm: datetime
    ip: str | None
    userAgent: str | None
    metodo: str | None
    versaoTextoAceite: str | None
    sha256Documento: str
    atestadoPor: str | None


class SignerOut(_Strict):
    nome: str
    email: str
    celular: str | None
    status: str
    token: str | None = (
        None  # só na criação: o banco guarda só o SHA-256; o integrador monta o link
    )
    evidencia: EvidenceOut | None = None


class EnvelopeOut(_Strict):
    id: str
    titulo: str
    status: str
    externalRef: str | None
    criadoEm: datetime
    expiraEm: datetime
    assinadoEm: datetime | None
    sha256Original: str
    sha256Final: str | None
    signatarios: list[SignerOut]


_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class EvidenciaIn(_Strict):
    """Evidência de rede do signatário, repassada pelo integrador (o `iss` dele é gravado)."""

    ip: str = Field(max_length=45)
    userAgent: str = Field(min_length=1, max_length=512)

    @field_validator("ip")
    @classmethod
    def _ip(cls, v: str) -> str:
        try:
            return str(ipaddress.ip_address(v.strip()))
        except ValueError:
            raise ValueError("IP inválido") from None

    @field_validator("userAgent")
    @classmethod
    def _user_agent(cls, v: str) -> str:
        if _CONTROL.search(v):
            raise ValueError("user-agent com caractere de controle")
        return v


class CodeIn(_Strict):
    evidencia: EvidenciaIn


class AcceptIn(_Strict):
    codigo: str = Field(pattern=r"^\d{6}$")
    nome: str = Field(min_length=2, max_length=200)
    cpf: str | None = Field(default=None, max_length=14)
    evidencia: EvidenciaIn

    @field_validator("cpf")
    @classmethod
    def _cpf(cls, v: str | None) -> str | None:
        return None if v is None else re.sub(r"[.\-\s]", "", v)


def envelope_out(envelope: d.Envelope, tokens: dict[str, str] | None = None) -> EnvelopeOut:
    signers = []
    for s in envelope.signers:
        evidence = None
        if s.status == d.ASSINADO and s.signed_at is not None:
            evidence = EvidenceOut(
                assinadoEm=s.signed_at,
                ip=s.ip,
                userAgent=s.user_agent,
                metodo=s.method,
                versaoTextoAceite=s.accept_text_version,
                sha256Documento=envelope.original_sha256,
                atestadoPor=s.attested_by,
            )
        signers.append(
            SignerOut(
                nome=s.name,
                email=s.email,
                celular=s.phone,
                status=s.status,
                token=(tokens or {}).get(s.id),
                evidencia=evidence,
            )
        )
    return EnvelopeOut(
        id=envelope.id,
        titulo=envelope.title,
        status=envelope.status,
        externalRef=envelope.external_ref,
        criadoEm=envelope.created_at,
        expiraEm=envelope.expires_at,
        assinadoEm=envelope.signed_at,
        sha256Original=envelope.original_sha256,
        sha256Final=envelope.final_sha256,
        signatarios=signers,
    )


class SignerSigningOut(_Strict):
    nome: str
    emailMascarado: str


class SigningViewOut(_Strict):
    """Dados para a tela de assinatura do integrador."""

    titulo: str
    signatario: SignerSigningOut
    status: str  # do signatário: PENDENTE ou ASSINADO
    exigeCpf: bool
    expiraEm: datetime
    textoAceite: str
    versaoTextoAceite: str


def mask_email(email: str) -> str:
    local, _, domain = email.partition("@")
    return f"{local[:1]}***@{domain}"


def signing_view_out(envelope: d.Envelope, signer: d.Signer) -> SigningViewOut:
    return SigningViewOut(
        titulo=envelope.title,
        signatario=SignerSigningOut(nome=signer.name, emailMascarado=mask_email(signer.email)),
        status=signer.status,
        exigeCpf=signer.cpf is not None,
        expiraEm=envelope.expires_at,
        textoAceite=d.ACCEPT_TEXT,
        versaoTextoAceite=d.ACCEPT_TEXT_VERSION,
    )


class EventOut(_Strict):
    seq: int
    tipo: str
    ocorridoEm: datetime
    ator: str  # `iss` do integrador que atestou, ou "rubrica-service"
    signatarioId: str | None
    dados: dict[str, Any]
    pessoal: dict[str, Any] | None  # IP, user-agent, nomes; None depois da exclusão LGPD
    anonimizado: bool
    hashAnterior: str
    hash: str


class HistoryOut(_Strict):
    envelopeId: str
    verificacao: str  # "ok" ou "quebrada"
    quebradaEm: int | None  # seq do primeiro evento inconsistente
    ultimoHash: str
    eventos: list[EventOut]


def history_out(history: History) -> HistoryOut:
    return HistoryOut(
        envelopeId=history.events[0].envelope_id,
        verificacao="ok" if history.broken_at is None else "quebrada",
        quebradaEm=history.broken_at,
        ultimoHash=history.events[-1].hash,
        eventos=[
            EventOut(
                seq=e.seq,
                tipo=e.type,
                ocorridoEm=e.at,
                ator=e.actor,
                signatarioId=e.signer_id,
                dados=json.loads(e.data),
                pessoal=e.personal,
                anonimizado=e.anonymized,
                hashAnterior=e.prev_hash,
                hash=e.hash,
            )
            for e in history.events
        ],
    )
