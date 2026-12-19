"""Configuração lida do ambiente. Nenhum valor secreto tem valor padrão.

Variável inválida ou obrigatória ausente recusa o boot com `RuntimeError` que cita só o NOME da
variável, nunca o valor.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

AMBIENTES_SEM_INTEGRACOES_OBRIGATORIAS = {"local", "teste"}
_NOME_CLIENTE = re.compile(r"^[a-z0-9][a-z0-9-]{1,39}$")


@dataclass(frozen=True)
class Settings:
    ambiente: str  # local | teste | alpha | beta | producao
    database_url: str = field(default="", repr=False)
    pdf_encryption_key: bytes = field(default=b"", repr=False)  # 32 bytes (AES-256-GCM)
    public_base_url: str = ""  # base dos links de assinatura, ex.: https://assinar.exemplo.com
    # (cliente, PEMs das chaves públicas Ed25519 aceitas; várias permitem rotação sem janela)
    service_public_keys: tuple[tuple[str, tuple[str, ...]], ...] = ()
    callback_secrets: tuple[tuple[str, str], ...] = field(default=(), repr=False)
    email_provider_url: str = ""
    email_provider_token: str = field(default="", repr=False)
    email_from: str = ""
    email_from_name: str = "Rubrica"
    trust_proxy: bool = False
    max_body_bytes: int = 14_680_064  # 14 MiB: PDF de 10 MiB vira ~13,4 MiB em base64

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            ambiente=os.getenv("AMBIENTE", "local"),
            database_url=os.getenv("DATABASE_URL", ""),
            pdf_encryption_key=_parse_key(os.getenv("PDF_ENCRYPTION_KEY")),
            public_base_url=os.getenv("PUBLIC_BASE_URL", "").rstrip("/"),
            service_public_keys=_parse_public_keys(os.getenv("SERVICE_JWT_PUBLIC_KEYS")),
            callback_secrets=_parse_callback_secrets(os.getenv("CALLBACK_SECRETS")),
            email_provider_url=os.getenv("EMAIL_PROVIDER_SERVICE_URL", "").rstrip("/"),
            email_provider_token=os.getenv("EMAIL_PROVIDER_SERVICE_TOKEN", ""),
            email_from=os.getenv("EMAIL_FROM", ""),
            email_from_name=os.getenv("EMAIL_FROM_NAME", "Rubrica"),
            trust_proxy=os.getenv("TRUST_PROXY", "false").lower() == "true",
            max_body_bytes=_parse_int("MAX_BODY_BYTES", 14_680_064, 1024, 33_554_432),
        )

    def validate_for_boot(self) -> None:
        # Sempre obrigatórias: sem banco ou sem chave de cifra o serviço não tem o que fazer.
        if not self.database_url:
            raise RuntimeError("DATABASE_URL é obrigatória")
        if len(self.pdf_encryption_key) != 32:
            raise RuntimeError("PDF_ENCRYPTION_KEY é obrigatória (base64 de 32 bytes)")
        if self.ambiente in AMBIENTES_SEM_INTEGRACOES_OBRIGATORIAS:
            return
        obrigatorias = {
            "SERVICE_JWT_PUBLIC_KEYS": self.service_public_keys,
            "PUBLIC_BASE_URL": self.public_base_url,
            "EMAIL_PROVIDER_SERVICE_URL": self.email_provider_url,
            "EMAIL_PROVIDER_SERVICE_TOKEN": self.email_provider_token,
            "EMAIL_FROM": self.email_from,
        }
        for nome, valor in obrigatorias.items():
            if not valor:
                raise RuntimeError(f"{nome} é obrigatória fora de local/teste")
        if not self.public_base_url.startswith("https://"):
            raise RuntimeError("PUBLIC_BASE_URL deve usar https fora de local/teste")


def _parse_int(nome: str, padrao: int, minimo: int, maximo: int) -> int:
    bruto = os.getenv(nome)
    if bruto is None or bruto == "":
        return padrao
    try:
        valor = int(bruto)
    except ValueError:
        raise RuntimeError(f"{nome} deve ser um inteiro") from None
    if not minimo <= valor <= maximo:
        raise RuntimeError(f"{nome} deve estar entre {minimo} e {maximo}")
    return valor


def _parse_key(bruto: str | None) -> bytes:
    if not bruto:
        return b""
    try:
        chave = base64.b64decode(bruto, validate=True)
    except (binascii.Error, ValueError):
        raise RuntimeError("PDF_ENCRYPTION_KEY deve ser base64 válido") from None
    if len(chave) != 32:
        raise RuntimeError("PDF_ENCRYPTION_KEY deve ter 32 bytes (base64)")
    return chave


def _parse_callback_secrets(bruto: str | None) -> tuple[tuple[str, str], ...]:
    if not bruto or bruto.strip() == "":
        return ()
    nome_var = "CALLBACK_SECRETS"
    try:
        dados = json.loads(bruto)
    except ValueError:
        raise RuntimeError(f"{nome_var} deve ser um JSON válido") from None
    if not isinstance(dados, dict):
        raise RuntimeError(f"{nome_var} deve ser um objeto JSON {{cliente: segredo}}")
    segredos: list[tuple[str, str]] = []
    for cliente, segredo in dados.items():
        if not _NOME_CLIENTE.fullmatch(str(cliente)):
            raise RuntimeError(f"{nome_var} contém um nome de cliente inválido")
        if not isinstance(segredo, str) or len(segredo) < 32:
            raise RuntimeError(f"{nome_var} exige segredos de ao menos 32 caracteres")
        segredos.append((cliente, segredo))
    return tuple(segredos)


def _parse_public_keys(bruto: str | None) -> tuple[tuple[str, tuple[str, ...]], ...]:
    if bruto is None or bruto.strip() == "":
        return ()
    nome_var = "SERVICE_JWT_PUBLIC_KEYS"
    try:
        dados = json.loads(bruto)
    except ValueError:
        raise RuntimeError(f"{nome_var} deve ser um JSON válido") from None
    if not isinstance(dados, dict):
        raise RuntimeError(f"{nome_var} deve ser um objeto JSON {{cliente: PEM ou lista de PEM}}")
    chaves: list[tuple[str, tuple[str, ...]]] = []
    for cliente, valor in dados.items():
        if not isinstance(cliente, str) or not _NOME_CLIENTE.fullmatch(cliente):
            raise RuntimeError(f"{nome_var} contém um nome de cliente inválido")
        pems = [valor] if isinstance(valor, str) else valor
        if not isinstance(pems, list) or not pems:
            raise RuntimeError(f"{nome_var} contém um cliente sem chave")
        for pem in pems:
            if not isinstance(pem, str):
                raise RuntimeError(f"{nome_var} contém uma chave que não é texto PEM")
            try:
                chave = serialization.load_pem_public_key(pem.encode())
            except ValueError:
                raise RuntimeError(f"{nome_var} contém uma chave PEM inválida") from None
            if not isinstance(chave, Ed25519PublicKey):
                raise RuntimeError(f"{nome_var} contém uma chave que não é Ed25519")
        chaves.append((cliente, tuple(pems)))
    return tuple(chaves)
