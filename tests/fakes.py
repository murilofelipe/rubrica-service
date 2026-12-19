"""Dublês de teste: provedor de e-mail e callback falsos. Nunca há chamada de rede real."""

from __future__ import annotations

from rubrica_service.domain import EmailUnavailable, Envelope


class FakeEmail:
    def __init__(self) -> None:
        self.sent: list[tuple[str, str]] = []  # (destinatário, código)
        self.fail = False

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
