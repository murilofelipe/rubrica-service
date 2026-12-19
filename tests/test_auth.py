"""JWT de serviço: o que é recusado e a regra "fora de /v1 só /health é pública"."""

from __future__ import annotations

from collections.abc import Callable

import pytest
from conftest import envelope_body
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from jwt_helpers import forged_alg_none, forged_hs256_with_public_key, sign

URL = "/v1/envelopes/00000000-0000-0000-0000-000000000000"


def test_sem_credencial_401(client: TestClient) -> None:
    r = client.get(URL)
    assert r.status_code == 401
    assert r.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"ttl": -10},  # expirado
        {"aud": "outro-servico"},
        {"iss": "desconhecido"},
        {"ttl": 3600},  # validade acima de 5 minutos
        {"omit": ["exp"]},
        {"omit": ["iat"]},
    ],
)
def test_jwt_invalido_401(
    client: TestClient, key_a: Ed25519PrivateKey, kwargs: dict[str, object]
) -> None:
    token = sign(key_a, **kwargs)  # type: ignore[arg-type]
    assert client.get(URL, headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_escopo_errado_403(client: TestClient, key_a: Ed25519PrivateKey) -> None:
    token = sign(key_a, scope="ocr")
    assert client.get(URL, headers={"Authorization": f"Bearer {token}"}).status_code == 403


def test_assinado_com_chave_de_outro_cliente_401(
    client: TestClient, key_b: Ed25519PrivateKey
) -> None:
    token = sign(key_b, iss="cliente-a")  # B finge ser A
    assert client.get(URL, headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_ataques_de_algoritmo_401(client: TestClient, public_pem: str) -> None:
    for forged in (forged_alg_none(), forged_hs256_with_public_key(public_pem)):
        assert client.get(URL, headers={"Authorization": f"Bearer {forged}"}).status_code == 401


def test_autenticacao_antes_do_corpo(client: TestClient, pdf_bytes: bytes) -> None:
    """Sem JWT, nem corpo inválido nem Content-Length ausente chegam a ser avaliados como 422."""
    r = client.post("/v1/envelopes", json=envelope_body(pdf_bytes, extra="x"))
    assert r.status_code == 401


def test_content_length_obrigatorio_e_teto(client: TestClient, headers_a: dict[str, str]) -> None:
    r = client.post(
        "/v1/envelopes", headers={**headers_a, "Content-Length": str(50_000_000)}, content=b"{}"
    )
    assert r.status_code == 413


def test_rotas_fora_de_v1_so_health(client: TestClient) -> None:
    """Toda rota registrada é /v1/* ou /health. Rota nova em outro lugar reprova aqui."""
    paths = {r.path for r in client.app.routes if isinstance(r, APIRoute)}  # type: ignore[attr-defined]
    for path in paths:
        assert path == "/health" or path.startswith("/v1/"), path
    # e as /v1 realmente exigem JWT (inclusive as que mudam estado)
    for path in (p for p in paths if p.startswith("/v1/")):
        concrete = path.replace("{envelope_id}", "00000000-0000-0000-0000-000000000000").replace(
            "{token}", "x"
        )
        for method in ("get", "post", "delete"):
            r = client.request(method, concrete, content=b"{}" if method == "post" else None)
            assert r.status_code in (401, 405, 411), (method, path, r.status_code)


def test_health_publico(client: TestClient) -> None:
    assert client.get("/health").json() == {"status": "ok"}


def test_sem_docs_nem_openapi(client: TestClient) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


def test_cabecalhos_de_seguranca(client: TestClient) -> None:
    r = client.get("/health")
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-content-type-options"] == "nosniff"


def test_auth_header_helper(auth_a: Callable[..., dict[str, str]]) -> None:
    assert auth_a()["Authorization"].startswith("Bearer ")
