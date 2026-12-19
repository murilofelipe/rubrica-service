"""Domínio do rubrica-service: tipos, regras e erros. Sem framework, sem banco, sem I/O.

Só biblioteca padrão (`secrets`, `hashlib`, `hmac`): token, código e hashes são regra de negócio.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime

# --- Estados -----------------------------------------------------------------------------------
PENDENTE = "PENDENTE"
ASSINADO = "ASSINADO"
CANCELADO = "CANCELADO"
EXPIRADO = "EXPIRADO"  # derivado: PENDENTE com a validade vencida (nunca gravado)

# --- Limites -----------------------------------------------------------------------------------
MAX_PDF_BYTES = 10_485_760  # 10 MiB
MAX_PDF_PAGES = 200
MAX_SIGNERS = 10
OTP_TTL_SECONDS = 600  # 10 min
OTP_MAX_SENDS = 5  # por signatário (o primeiro envio conta)
OTP_MIN_INTERVAL_SECONDS = 60
MAX_FAILED_ATTEMPTS = 5  # a quinta falha bloqueia o token
METHOD_EMAIL_OTP = "EMAIL_OTP"

# Versão do texto de aceite. Mudou o texto, mude a versão: ela vai nas evidências da assinatura.
ACCEPT_TEXT_VERSION = "2026-12-v1"
ACCEPT_TEXT = (
    "Li o documento acima e concordo com o seu conteúdo. Declaro que a minha assinatura "
    "eletrônica, feita com a confirmação de um código enviado ao meu e-mail, é admitida entre as "
    "partes como válida e verdadeira, nos termos do art. 10, § 2º, da MP 2.200-2/2001."
)


# --- Erros (a camada HTTP os traduz em status; nenhuma mensagem leva dado pessoal) ---------------
class DomainError(Exception):
    status = 400
    code = "erro"


class InvalidRequest(DomainError):
    status = 422
    code = "requisição inválida"


class NotFound(DomainError):
    status = 404
    code = "não encontrado"


class Conflict(DomainError):
    status = 409
    code = "conflito"


class Gone(DomainError):
    """Envelope cancelado ou expirado."""

    status = 410
    code = "indisponível"


class Blocked(DomainError):
    status = 403
    code = "bloqueado"


class WrongCredentials(DomainError):
    """Código, nome ou CPF não conferem."""

    status = 422
    code = "dados não conferem"


class TooManyRequests(DomainError):
    status = 429
    code = "muitas tentativas"


class NotReady(DomainError):
    """PDF final pedido antes de o envelope estar ASSINADO."""

    status = 409
    code = "envelope não assinado"


class EmailUnavailable(DomainError):
    status = 503
    code = "envio de e-mail indisponível"


# --- Dados -------------------------------------------------------------------------------------
@dataclass(frozen=True)
class SignerInput:
    name: str
    email: str
    phone: str | None = None
    cpf: str | None = None  # só dígitos


@dataclass
class Signer:
    id: str
    position: int
    name: str
    email: str
    phone: str | None
    cpf: str | None  # só dígitos, já decifrado
    status: str = PENDENTE
    failed_attempts: int = 0
    blocked: bool = False
    otp_hash: str | None = None
    otp_expires_at: datetime | None = None
    otp_sends: int = 0
    otp_last_sent_at: datetime | None = None
    signed_at: datetime | None = None
    ip: str | None = None
    user_agent: str | None = None
    method: str | None = None
    accept_text_version: str | None = None
    signed_name: str | None = None
    attested_by: str | None = None  # `iss` do integrador que atestou IP e user-agent


@dataclass
class Envelope:
    id: str
    client: str
    title: str
    status: str
    external_ref: str | None
    callback_url: str | None
    original_sha256: str
    final_sha256: str | None
    created_at: datetime
    expires_at: datetime
    signed_at: datetime | None
    signers: list[Signer] = field(default_factory=list)

    def effective_status(self, now: datetime) -> str:
        if self.status == PENDENTE and self.expires_at <= now:
            return EXPIRADO
        return self.status


# --- Funções puras -----------------------------------------------------------------------------
def new_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    """SHA-256 em hex; é o que o banco guarda. O token tem 256 bits: não precisa de sal."""
    return hashlib.sha256(token.encode()).hexdigest()


def new_code() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def hash_code(code: str, token_hash: str) -> str:
    """HMAC do código com o hash do token como chave: o hash do código não serve em outro token."""
    return hmac.new(token_hash.encode(), code.encode(), hashlib.sha256).hexdigest()


def same(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_name(name: str) -> str:
    """Sem acento, minúsculas e espaços colapsados: 'José  Silva' == 'jose silva'."""
    decomposed = unicodedata.normalize("NFKD", name)
    plain = "".join(c for c in decomposed if not unicodedata.combining(c))
    return " ".join(plain.casefold().split())


def valid_cpf(cpf: str) -> bool:
    if not re.fullmatch(r"\d{11}", cpf) or len(set(cpf)) == 1:
        return False
    for size in (9, 10):
        total = sum(int(d) * w for d, w in zip(cpf[:size], range(size + 1, 1, -1), strict=True))
        if int(cpf[size]) != (total * 10 % 11) % 10:
            return False
    return True


def mask_cpf(cpf: str) -> str:
    return f"***.***.***-{cpf[-2:]}"
