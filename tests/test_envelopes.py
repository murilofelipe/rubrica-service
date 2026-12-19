"""Rotas internas: criação, leitura, isolamento por cliente, cancelamento e LGPD."""

from __future__ import annotations

import base64
from typing import Any

import psycopg
from conftest import envelope_body, make_pdf
from fastapi.testclient import TestClient


def create(client: TestClient, headers: dict[str, str], pdf: bytes, **kw: object) -> dict[str, Any]:
    r = client.post("/v1/envelopes", headers=headers, json=envelope_body(pdf, **kw))
    assert r.status_code == 201, r.text
    return dict(r.json())


def test_criar_devolve_link_e_hash(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes
) -> None:
    import hashlib

    body = create(client, headers_a, pdf_bytes)
    assert body["status"] == "PENDENTE"
    assert body["sha256Original"] == hashlib.sha256(pdf_bytes).hexdigest()
    link = body["signatarios"][0]["assinaturaUrl"]
    assert link.startswith("https://assinar.exemplo.test/s/")
    assert len(link.rsplit("/", 1)[1]) >= 43  # 32 bytes em base64 url-safe


def test_banco_guarda_so_hash_do_token_e_pdf_cifrado(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes, database_url: str
) -> None:
    body = create(client, headers_a, pdf_bytes)
    token = body["signatarios"][0]["assinaturaUrl"].rsplit("/", 1)[1]
    with psycopg.connect(database_url) as conn:
        (token_hash,) = conn.execute("SELECT token_hash FROM signers").fetchone()  # type: ignore[misc]
        (blob,) = conn.execute("SELECT original_pdf FROM envelopes").fetchone()  # type: ignore[misc]
    assert token_hash != token and len(token_hash) == 64
    assert token not in token_hash
    assert b"%PDF" not in bytes(blob)
    assert b"Contrato de teste" not in bytes(blob)


def test_get_nao_devolve_token(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes
) -> None:
    created = create(client, headers_a, pdf_bytes)
    body = client.get(f"/v1/envelopes/{created['id']}", headers=headers_a).json()
    assert body["signatarios"][0]["assinaturaUrl"] is None
    assert body["signatarios"][0]["evidencia"] is None


def test_cliente_b_nao_ve_envelope_de_a(
    client: TestClient, headers_a: dict[str, str], auth_b: dict[str, str], pdf_bytes: bytes
) -> None:
    created = create(client, headers_a, pdf_bytes)
    url = f"/v1/envelopes/{created['id']}"
    assert client.get(url, headers=auth_b).status_code == 404
    assert client.get(url + "/pdf", headers=auth_b).status_code == 404
    assert client.post(url + "/cancelar", headers=auth_b).status_code == 404
    assert client.get(url, headers=headers_a).status_code == 200


def test_pdf_so_depois_de_assinado(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes
) -> None:
    created = create(client, headers_a, pdf_bytes)
    assert client.get(f"/v1/envelopes/{created['id']}/pdf", headers=headers_a).status_code == 409


def test_id_que_nao_e_uuid_404(client: TestClient, headers_a: dict[str, str]) -> None:
    assert client.get("/v1/envelopes/abc", headers=headers_a).status_code == 404


def test_cancelar(client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes) -> None:
    created = create(client, headers_a, pdf_bytes)
    r = client.post(f"/v1/envelopes/{created['id']}/cancelar", headers=headers_a)
    assert r.status_code == 200 and r.json()["status"] == "CANCELADO"
    # idempotente, e o externalRef fica livre para um envelope novo
    assert (
        client.post(f"/v1/envelopes/{created['id']}/cancelar", headers=headers_a).status_code == 200
    )
    create(client, headers_a, pdf_bytes)


def test_external_ref_duplicado_409(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes
) -> None:
    create(client, headers_a, pdf_bytes)
    r = client.post("/v1/envelopes", headers=headers_a, json=envelope_body(pdf_bytes))
    assert r.status_code == 409


def test_validacoes(client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes) -> None:
    def post(**kw: object) -> Any:
        return client.post("/v1/envelopes", headers=headers_a, json=envelope_body(pdf_bytes, **kw))

    assert post(pdfBase64="@@@@@@@@@@").status_code == 422
    assert post(pdfBase64=base64.b64encode(b"nao sou pdf").decode()).status_code == 422
    assert post(campoNovo=1).status_code == 422  # extra="forbid"
    assert post(signatarios=[]).status_code == 422
    assert post(signatarios=[{"nome": "Ana Lima", "email": "invalido"}]).status_code == 422
    assert (
        post(signatarios=[{"nome": "Ana Lima", "email": "a@x.invalid", "cpf": "11111111111"}])
    ).status_code == 422
    assert post(validadeDias=0).status_code == 422
    assert post(callbackUrl="ftp://x.invalid/cb").status_code == 422
    two_same = [
        {"nome": "Ana Lima", "email": "a@x.invalid"},
        {"nome": "Ana Lima", "email": "A@x.invalid"},
    ]
    assert post(signatarios=two_same).status_code == 422


def test_erro_de_validacao_nao_ecoa_valor(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes
) -> None:
    r = client.post(
        "/v1/envelopes",
        headers=headers_a,
        json=envelope_body(
            pdf_bytes, signatarios=[{"nome": "Ana Lima", "email": "segredo-invalido"}]
        ),
    )
    assert "segredo-invalido" not in r.text and "Traceback" not in r.text


def test_pdf_grande_e_com_senha_recusados(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes
) -> None:
    import io

    from pypdf import PdfReader, PdfWriter

    writer = PdfWriter(clone_from=PdfReader(io.BytesIO(pdf_bytes)))
    writer.encrypt("senha")
    out = io.BytesIO()
    writer.write(out)
    r = client.post("/v1/envelopes", headers=headers_a, json=envelope_body(out.getvalue()))
    assert r.status_code == 422
    big = make_pdf() + b"0" * 10_500_000
    r = client.post("/v1/envelopes", headers=headers_a, json=envelope_body(big))
    assert r.status_code == 422


def test_callback_sem_segredo_do_cliente_422(
    client: TestClient, auth_b: dict[str, str], pdf_bytes: bytes
) -> None:
    r = client.post(
        "/v1/envelopes",
        headers=auth_b,
        json=envelope_body(pdf_bytes, callbackUrl="https://b.invalid/cb"),
    )
    assert r.status_code == 422


def test_lgpd_apaga_por_external_ref_so_do_proprio_cliente(
    client: TestClient,
    headers_a: dict[str, str],
    auth_b: dict[str, str],
    pdf_bytes: bytes,
    database_url: str,
) -> None:
    mine = create(client, headers_a, pdf_bytes, externalRef="ref-x")
    theirs = create(client, auth_b, pdf_bytes, externalRef="ref-x")  # mesmo ref, outro cliente
    r = client.delete("/v1/envelopes?externalRef=ref-x", headers=auth_b)
    assert r.json() == {"removidos": 1}
    assert client.get(f"/v1/envelopes/{theirs['id']}", headers=auth_b).status_code == 404
    assert client.get(f"/v1/envelopes/{mine['id']}", headers=headers_a).status_code == 200
    r = client.delete("/v1/envelopes?externalRef=ref-x", headers=headers_a)
    assert r.json() == {"removidos": 1}
    with psycopg.connect(database_url) as conn:
        assert conn.execute("SELECT count(*) FROM signers").fetchone() == (0,)
        assert conn.execute("SELECT count(*) FROM envelopes").fetchone() == (0,)
    assert client.delete("/v1/envelopes", headers=headers_a).status_code == 422  # ref obrigatório
