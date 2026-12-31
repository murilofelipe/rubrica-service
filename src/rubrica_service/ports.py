"""Portas: o que os casos de uso precisam do mundo externo. Os adaptadores as implementam."""

from __future__ import annotations

from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from rubrica_service.domain import Envelope, Event, NewEvent, Signer


class EmailSender(Protocol):
    def send_code(self, to: str, code: str, title: str) -> None:
        """Lança EmailUnavailable se o envio falhar."""
        ...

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
        """Confirmação com o PDF final anexo. Lança EmailUnavailable se o envio falhar."""
        ...


class PdfTools(Protocol):
    def inspect(self, pdf: bytes) -> int:
        """Número de páginas. Lança InvalidRequest se não for um PDF utilizável."""
        ...

    def with_evidence(self, original: bytes, envelope: Envelope, events: list[Event]) -> bytes:
        """O original seguido da página de evidências (com o resumo do histórico)."""
        ...


class CallbackNotifier(Protocol):
    def notify(self, envelope: Envelope) -> None:
        """Melhor esforço: nunca lança. Só id e status vão no corpo."""
        ...


class Tx(Protocol):
    """Operações dentro de uma transação (sai do `with` sem erro = commit).

    A cifra em repouso (PDFs e CPF) é problema do adaptador: aqui tudo trafega em claro.
    """

    def add_envelope(
        self, envelope: Envelope, original_pdf: bytes, token_hashes: dict[str, str]
    ) -> None:
        """`token_hashes`: id do signatário -> SHA-256 do token."""
        ...

    def external_ref_in_use(self, client: str, external_ref: str) -> bool: ...

    def get_envelope(
        self, envelope_id: str, client: str | None, lock: bool = False
    ) -> Envelope | None:
        """Com `client`, só devolve envelope dele. `lock` trava a linha até o fim da transação."""
        ...

    def find_signer(
        self, token_hash: str, lock: bool = False
    ) -> tuple[Envelope, Signer] | None: ...

    def save_signer(self, signer: Signer) -> None: ...

    def original_pdf(self, envelope_id: str) -> bytes: ...

    def final_pdf(self, envelope_id: str) -> bytes | None: ...

    def mark_signed(self, envelope: Envelope, final_pdf: bytes) -> None: ...

    def cancel(self, envelope_id: str) -> None: ...

    def delete_by_external_ref(self, client: str, external_ref: str) -> list[str]:
        """Apaga envelopes, PDFs, signatários e a chave do envelope (crypto-shredding). Os eventos
        ficam (são só de acréscimo), com os campos pessoais ilegíveis. Devolve os ids apagados."""
        ...

    def append_event(self, event: NewEvent) -> Event:
        """Acrescenta ao histórico do envelope, na mesma transação da ação (encadeia o hash)."""
        ...

    def list_events(self, envelope_id: str, client: str) -> list[Event]:
        """Em ordem de `seq`; vazio se não há histórico desse envelope para o cliente."""
        ...


class Repository(Protocol):
    def transaction(self) -> AbstractContextManager[Tx]: ...


@dataclass(frozen=True)
class RequestContext:
    """Quem opera (`client` = `iss` do integrador) e a evidência de rede que ele repassou."""

    client: str
    ip: str
    user_agent: str
    now: datetime
