"""Fixtures. Banco descartável (Postgres local) e chaves só em memória."""

from __future__ import annotations

import base64
import io
import os
import uuid
from collections.abc import Callable, Iterator

import psycopg
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fakes import FakeCallback, FakeEmail
from fastapi.testclient import TestClient
from jwt_helpers import sign
from reportlab.pdfgen import canvas

from rubrica_service.adapters.migrations import apply_migrations
from rubrica_service.config import Settings
from rubrica_service.main import create_app

ADMIN_URL = os.getenv("TEST_DATABASE_ADMIN_URL", "postgresql://postgres@localhost:55440/postgres")
CALLBACK_SECRET = "s" * 40


def _pem(key: Ed25519PrivateKey) -> str:
    return (
        key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    """Um banco novo por sessão de testes, apagado no fim. NUNCA aponta para banco persistente."""
    name = f"rubrica_test_{uuid.uuid4().hex[:10]}"
    try:
        with psycopg.connect(ADMIN_URL, autocommit=True) as admin:
            admin.execute(f'CREATE DATABASE "{name}"')
    except psycopg.OperationalError as exc:
        pytest.fail(f"Postgres de teste indisponível ({ADMIN_URL}): {exc}")
    url = ADMIN_URL.rsplit("/", 1)[0] + "/" + name
    apply_migrations(url)
    yield url
    with psycopg.connect(ADMIN_URL, autocommit=True) as admin:
        admin.execute(f'DROP DATABASE "{name}" WITH (FORCE)')


@pytest.fixture(scope="session")
def key_a() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture(scope="session")
def key_b() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture(scope="session")
def public_pem(key_a: Ed25519PrivateKey) -> str:
    return _pem(key_a)


@pytest.fixture
def settings(database_url: str, key_a: Ed25519PrivateKey, key_b: Ed25519PrivateKey) -> Settings:
    return Settings(
        ambiente="teste",
        database_url=database_url,
        pdf_encryption_key=os.urandom(32),
        public_base_url="https://assinar.exemplo.test",
        service_public_keys=(("cliente-a", (_pem(key_a),)), ("cliente-b", (_pem(key_b),))),
        callback_secrets=(("cliente-a", CALLBACK_SECRET),),
    )


@pytest.fixture(autouse=True)
def clean_db(database_url: str) -> Iterator[None]:
    yield
    with psycopg.connect(database_url, autocommit=True) as conn:
        conn.execute("DELETE FROM envelopes")  # signers saem em cascata


@pytest.fixture
def email() -> FakeEmail:
    return FakeEmail()


@pytest.fixture
def callback() -> FakeCallback:
    return FakeCallback()


@pytest.fixture
def client(settings: Settings, email: FakeEmail, callback: FakeCallback) -> TestClient:
    return TestClient(create_app(settings, email=email, callback=callback))


@pytest.fixture
def auth_a(key_a: Ed25519PrivateKey) -> Callable[..., dict[str, str]]:
    return lambda **kw: {"Authorization": f"Bearer {sign(key_a, **kw)}"}


@pytest.fixture
def auth_b(key_b: Ed25519PrivateKey) -> dict[str, str]:
    return {"Authorization": f"Bearer {sign(key_b, iss='cliente-b')}"}


@pytest.fixture
def headers_a(auth_a: Callable[..., dict[str, str]]) -> dict[str, str]:
    return auth_a()


def make_pdf(pages: int = 1) -> bytes:
    buffer = io.BytesIO()
    pdf = canvas.Canvas(buffer)
    for n in range(pages):
        pdf.drawString(72, 720, f"Contrato de teste, pagina {n + 1}")
        pdf.showPage()
    pdf.save()
    return buffer.getvalue()


@pytest.fixture
def pdf_bytes() -> bytes:
    return make_pdf()


def envelope_body(pdf: bytes, **overrides: object) -> dict[str, object]:
    body: dict[str, object] = {
        "titulo": "Contrato de teste",
        "pdfBase64": base64.b64encode(pdf).decode(),
        "signatarios": [
            {
                "nome": "Maria da Silva",
                "email": "maria@exemplo.invalid",
                "celular": "+5511999990000",
            }
        ],
        "externalRef": "contrato-1",
    }
    body.update(overrides)
    return body


def token_of(link: str) -> str:
    return link.rsplit("/s/", 1)[1]
