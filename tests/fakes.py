"""Dublês de teste: provedor de e-mail e callback falsos. Nunca há chamada de rede real."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from rubrica_service.domain import EmailUnavailable, Envelope


class FakeEmail:
    def __init__(self) -> None:
        self.sent: list[tuple[str, str]] = []  # (destinatário, código)
        self.fail = False
        self.signed: list[dict[str, Any]] = []  # cópias assinadas entregues
        self.signed_attempts: list[str] = []  # chave de idempotência de cada tentativa
        self.fail_signed_to: set[str] = set()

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
        self.signed_attempts.append(idempotency_key)
        if to in self.fail_signed_to:
            raise EmailUnavailable("fora do ar")
        self.signed.append({"to": to, "name": name, "sha256": sha256, "pdf": pdf})

    def send_code(self, to: str, code: str, title: str) -> None:
        if self.fail:
            raise EmailUnavailable("fora do ar")
        self.sent.append((to, code))

    @property
    def last_code(self) -> str:
        return self.sent[-1][1]


class FakeCallback:
    def __init__(self) -> None:
        self.notified: list[Envelope] = []

    def notify(self, envelope: Envelope) -> None:
        self.notified.append(envelope)
