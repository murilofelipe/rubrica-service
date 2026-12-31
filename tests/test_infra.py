"""Migrations, configuração de boot, cifra e adaptador de e-mail."""

from __future__ import annotations

import base64
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import psycopg
import pytest

from rubrica_service.adapters.aes_cipher import AesGcmCipher
from rubrica_service.adapters.email_provider import EmailProviderSender
from rubrica_service.adapters.migrations import MIGRATIONS_DIR, apply_migrations
from rubrica_service.config import Settings
from rubrica_service.domain import EmailUnavailable
from rubrica_service.main import create_app


def test_migrations_idempotentes(database_url: str) -> None:
    assert apply_migrations(database_url) == []  # já aplicadas pela fixture da sessão
    with psycopg.connect(database_url) as conn:
        versions = conn.execute("SELECT version FROM schema_migrations ORDER BY 1").fetchall()
    assert versions == [(f.stem,) for f in sorted(MIGRATIONS_DIR.glob("0*.sql"))]


def test_migration_nova_e_aplicada_uma_vez_e_alterada_recusa(
    database_url: str, tmp_path: Path
) -> None:
    sql_dir = tmp_path / "m"
    sql_dir.mkdir()
    (sql_dir / "0001_a.sql").write_text("CREATE TABLE tmp_mig_a (x int);")
    try:
        assert apply_migrations(database_url, sql_dir) == ["0001_a"]
        assert apply_migrations(database_url, sql_dir) == []
        (sql_dir / "0001_a.sql").write_text("CREATE TABLE tmp_mig_a (x int, y int);")
        with pytest.raises(RuntimeError, match="0001_a"):
            apply_migrations(database_url, sql_dir)
    finally:
        with psycopg.connect(database_url, autocommit=True) as conn:
            conn.execute("DROP TABLE IF EXISTS tmp_mig_a")
            conn.execute("DELETE FROM schema_migrations WHERE version = '0001_a'")


def test_migration_com_erro_nao_deixa_rastro(database_url: str, tmp_path: Path) -> None:
    (tmp_path / "0001_ruim.sql").write_text("CREATE TABLE tmp_mig_b (x int); SELECT 1/0;")
    with pytest.raises(psycopg.Error):
        apply_migrations(database_url, tmp_path)
    with psycopg.connect(database_url) as conn:
        assert conn.execute("SELECT to_regclass('tmp_mig_b')").fetchone() == (None,)
        assert conn.execute(
            "SELECT count(*) FROM schema_migrations WHERE version='0001_ruim'"
        ).fetchone() == (0,)


def test_boot_recusa_sem_variavel_obrigatoria(database_url: str) -> None:
    key = os.urandom(32)
    with pytest.raises(RuntimeError, match="DATABASE_URL"):
        Settings(ambiente="teste", pdf_encryption_key=key).validate_for_boot()
    with pytest.raises(RuntimeError, match="PDF_ENCRYPTION_KEY"):
        Settings(ambiente="teste", database_url=database_url).validate_for_boot()
    with pytest.raises(RuntimeError, match="SERVICE_JWT_PUBLIC_KEYS"):
        Settings(
            ambiente="alpha", database_url=database_url, pdf_encryption_key=key
        ).validate_for_boot()
    with pytest.raises(RuntimeError) as exc:
        create_app(
            Settings(
                ambiente="alpha", database_url="postgresql://segredo-na-url", pdf_encryption_key=key
            )
        )
    assert "segredo-na-url" not in str(exc.value)


def test_config_do_ambiente(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PDF_ENCRYPTION_KEY", "curta")
    with pytest.raises(RuntimeError, match="PDF_ENCRYPTION_KEY"):
        Settings.from_env()
    monkeypatch.setenv("PDF_ENCRYPTION_KEY", base64.b64encode(os.urandom(32)).decode())
    monkeypatch.setenv("CALLBACK_SECRETS", '{"cliente-a": "curto"}')
    with pytest.raises(RuntimeError, match="CALLBACK_SECRETS"):
        Settings.from_env()
    monkeypatch.setenv("CALLBACK_SECRETS", '{"cliente-a": "' + "x" * 32 + '"}')
    s = Settings.from_env()
    assert s.callback_secrets == (("cliente-a", "x" * 32),)
    assert "x" * 32 not in repr(s) and "PDF" not in repr(s.pdf_encryption_key)[:0]


def test_cifra_amarrada_ao_contexto() -> None:
    cipher = AesGcmCipher(os.urandom(32))
    blob = cipher.encrypt(b"conteudo", "a:original")
    assert cipher.decrypt(blob, "a:original") == b"conteudo"
    with pytest.raises(ValueError):
        cipher.decrypt(blob, "b:original")  # blob copiado para outro registro não abre
    assert cipher.encrypt(b"conteudo", "a:original") != blob  # nonce novo a cada vez


def test_email_provider_copia_assinada(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake_post(url: str, **kw: Any) -> httpx.Response:
        seen.update(url=url, **kw)
        return httpx.Response(202, json={"id": "1", "status": "sent"})

    monkeypatch.setattr(httpx, "post", fake_post)
    sender = EmailProviderSender("http://email:8080", "tok", "no-reply@exemplo.invalid", "Rubrica")
    args = (
        "a@exemplo.invalid",
        "<i>Ana</i>",
        "Contrato <b>\r\nBcc: x " + "y" * 600,
        datetime(2026, 12, 31, 23, 5, tzinfo=timezone(timedelta(hours=-4))),
        "ab" * 32,
        b"%PDF-1.4 teste",
        "envelope:signatario",
    )
    sender.send_signed(*args)
    body = seen["json"]
    assert seen["timeout"] == 60.0
    assert body["to"] == "a@exemplo.invalid" and body["client"] == "rubrica-service"
    assert body["idempotency_key"] == "envelope:signatario"
    assert body["tags"] == [{"name": "tipo", "value": "documento_assinado"}]
    assert body["attachments"] == [
        {
            "filename": "documento-assinado.pdf",
            "content": base64.b64encode(b"%PDF-1.4 teste").decode(),
        }
    ]
    assert body["subject"].startswith("Documento assinado: Contrato <b> Bcc: x y")
    assert "\n" not in body["subject"] and "\r" not in body["subject"]
    assert len(body["subject"]) <= 500
    html = body["html"]
    assert "&lt;i&gt;Ana&lt;/i&gt;" in html and "&lt;b&gt;" in html and "<i>" not in html
    assert "01/01/2027 às 03:05 (UTC)" in html and "ab" * 32 in html
    assert "ICP" not in html

    monkeypatch.setattr(
        httpx, "post", lambda *a, **k: httpx.Response(400, json={"error": "payload inválido"})
    )
    with pytest.raises(EmailUnavailable):
        sender.send_signed(*args)


def test_email_provider_contrato(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake_post(url: str, **kw: Any) -> httpx.Response:
        seen.update(url=url, **kw)
        # O provedor responde 202 sempre; o resultado real vem em `status`.
        return httpx.Response(202, json={"id": "1", "status": "sent"})

    monkeypatch.setattr(httpx, "post", fake_post)
    sender = EmailProviderSender("http://email:8080", "tok", "no-reply@exemplo.invalid", "Rubrica")
    sender.send_code("a@exemplo.invalid", "123456", "Contrato <b>")
    assert seen["url"] == "http://email:8080/internal/emails/send"
    assert seen["headers"] == {"Authorization": "Bearer tok"}
    assert seen["json"]["client"] == "rubrica-service" and seen["json"]["to"] == "a@exemplo.invalid"
    assert "123456" in seen["json"]["html"] and "&lt;b&gt;" in seen["json"]["html"]

    monkeypatch.setattr(
        httpx, "post", lambda *a, **k: httpx.Response(202, json={"status": "failed"})
    )
    with pytest.raises(EmailUnavailable):
        sender.send_code("a@exemplo.invalid", "123456", "x")

    def down(*a: Any, **k: Any) -> httpx.Response:
        raise httpx.ConnectError("x")

    monkeypatch.setattr(httpx, "post", down)
    with pytest.raises(EmailUnavailable):
        sender.send_code("a@exemplo.invalid", "123456", "x")
