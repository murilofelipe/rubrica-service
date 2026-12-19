"""Contratos HTTP (Pydantic, `extra="forbid"`). Sem regra de negócio além do formato."""

from __future__ import annotations

import base64
import binascii
import re
from datetime import datetime
from typing import Annotated
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from rubrica_service import domain as d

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


class SignerOut(_Strict):
    nome: str
    email: str
    celular: str | None
    status: str
    assinaturaUrl: str | None = None  # só na criação: depois disso o token não existe mais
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


class CodeIn(_Strict):
    pass


class AcceptIn(_Strict):
    codigo: str = Field(pattern=r"^\d{6}$")
    nome: str = Field(min_length=2, max_length=200)
    cpf: str | None = Field(default=None, max_length=14)

    @field_validator("cpf")
    @classmethod
    def _cpf(cls, v: str | None) -> str | None:
        return None if v is None else re.sub(r"[.\-\s]", "", v)


def envelope_out(envelope: d.Envelope, links: dict[str, str] | None = None) -> EnvelopeOut:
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
            )
        signers.append(
            SignerOut(
                nome=s.name,
                email=s.email,
                celular=s.phone,
                status=s.status,
                assinaturaUrl=(links or {}).get(s.id),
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
