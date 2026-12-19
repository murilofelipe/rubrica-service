"""Fluxo público de assinatura, evidências, bloqueios e callback."""

from __future__ import annotations

import hashlib
import io
from datetime import UTC, datetime
from typing import Any

import httpx
import psycopg
import pytest
from conftest import CALLBACK_SECRET, envelope_body, token_of
from fakes import FakeCallback, FakeEmail
from fastapi.testclient import TestClient
from pypdf import PdfReader

from rubrica_service.adapters.http_callback import HttpCallbackNotifier, sign_body
from rubrica_service.domain import ACCEPT_TEXT_VERSION, Envelope

JSON = {"Content-Type": "application/json"}


def make(
    client: TestClient, headers: dict[str, str], pdf: bytes, **kw: object
) -> tuple[str, list[str]]:
    r = client.post("/v1/envelopes", headers=headers, json=envelope_body(pdf, **kw))
    assert r.status_code == 201, r.text
    body = r.json()
    return body["id"], [token_of(s["assinaturaUrl"]) for s in body["signatarios"]]


def ask_code(client: TestClient, token: str, email: FakeEmail) -> str:
    r = client.post(f"/s/{token}/codigo", json={})
    assert r.status_code == 202, r.text
    return email.last_code


def accept(
    client: TestClient, token: str, code: str, name: str = "Maria da Silva", **kw: Any
) -> Any:
    return client.post(
        f"/s/{token}/aceite",
        json={"codigo": code, "nome": name, **kw},
        headers={"User-Agent": "TesteBrowser/1.0", "X-Forwarded-For": "1.2.3.4"},
    )


def sql(url: str, query: str, params: tuple[Any, ...] = ()) -> None:
    with psycopg.connect(url, autocommit=True) as conn:
        conn.execute(query, params)  # type: ignore[arg-type]


def test_fluxo_completo(
    client: TestClient,
    headers_a: dict[str, str],
    pdf_bytes: bytes,
    email: FakeEmail,
    callback: FakeCallback,
) -> None:
    eid, (token,) = make(client, headers_a, pdf_bytes)

    page = client.get(f"/s/{token}")
    assert page.status_code == 200 and "Maria da Silva" in page.text
    assert f'src="/s/{token}/pdf"' in page.text
    csp = page.headers["content-security-policy"]
    assert "frame-ancestors 'self'" in csp and "default-src 'none'" in csp
    assert page.headers["cache-control"] == "no-store"
    assert client.get(f"/s/{token}/pdf").content == pdf_bytes

    code = ask_code(client, token, email)
    assert email.sent[0][0] == "maria@exemplo.invalid"
    assert accept(client, token, code, name="maria DA silva").json() == {"status": "assinado"}

    envelope = client.get(f"/v1/envelopes/{eid}", headers=headers_a).json()
    assert envelope["status"] == "ASSINADO"
    evidence = envelope["signatarios"][0]["evidencia"]
    assert evidence["metodo"] == "EMAIL_OTP"
    assert evidence["versaoTextoAceite"] == ACCEPT_TEXT_VERSION
    assert evidence["userAgent"] == "TesteBrowser/1.0"
    assert evidence["ip"] == "testclient"  # TRUST_PROXY desligado: XFF é ignorado
    assert evidence["sha256Documento"] == hashlib.sha256(pdf_bytes).hexdigest()

    final = client.get(f"/v1/envelopes/{eid}/pdf", headers=headers_a)
    assert final.status_code == 200 and final.headers["content-type"] == "application/pdf"
    assert hashlib.sha256(final.content).hexdigest() == envelope["sha256Final"]
    reader = PdfReader(io.BytesIO(final.content))
    assert len(reader.pages) == 2  # original + página de evidências
    text = reader.pages[1].extract_text()
    assert "evidências" in text and hashlib.sha256(pdf_bytes).hexdigest()[:20] in text
    assert "Maria da Silva" in text and "EMAIL_OTP" in text
    assert [e.status for e in callback.notified] == ["ASSINADO"]


def test_ip_so_com_trust_proxy(
    settings: Any, pdf_bytes: bytes, headers_a: dict[str, str], email: FakeEmail
) -> None:
    from dataclasses import replace

    from rubrica_service.main import create_app

    app = create_app(replace(settings, trust_proxy=True), email=email, callback=FakeCallback())
    c = TestClient(app)
    eid, (token,) = make(c, headers_a, pdf_bytes)
    code = ask_code(c, token, email)
    c.post(
        f"/s/{token}/aceite",
        json={"codigo": code, "nome": "Maria da Silva"},
        headers={"X-Forwarded-For": "6.6.6.6, 9.9.9.9"},  # a esquerda é forjável
    )
    ip = c.get(f"/v1/envelopes/{eid}", headers=headers_a).json()["signatarios"][0]["evidencia"][
        "ip"
    ]
    assert ip == "9.9.9.9"


def test_token_reusado_depois_de_assinar(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes, email: FakeEmail
) -> None:
    _, (token,) = make(client, headers_a, pdf_bytes)
    code = ask_code(client, token, email)
    assert accept(client, token, code).status_code == 200
    assert accept(client, token, code).status_code == 409
    assert client.post(f"/s/{token}/codigo", json={}).status_code == 409
    page = client.get(f"/s/{token}")
    assert "já foi registrada" in page.text


def test_token_desconhecido_404(client: TestClient) -> None:
    assert client.get("/s/naoexiste").status_code == 404
    assert client.post("/s/naoexiste/codigo", json={}).status_code == 404
    assert accept(client, "naoexiste", "123456").status_code == 404


def test_envelope_expirado_410(
    client: TestClient,
    headers_a: dict[str, str],
    pdf_bytes: bytes,
    email: FakeEmail,
    database_url: str,
) -> None:
    eid, (token,) = make(client, headers_a, pdf_bytes)
    code = ask_code(client, token, email)
    sql(database_url, "UPDATE envelopes SET expires_at = now() - interval '1 minute'")
    assert client.get(f"/s/{token}").status_code == 410
    assert accept(client, token, code).status_code == 410
    assert client.get(f"/v1/envelopes/{eid}", headers=headers_a).json()["status"] == "EXPIRADO"


def test_cancelado_410(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes, email: FakeEmail
) -> None:
    eid, (token,) = make(client, headers_a, pdf_bytes)
    client.post(f"/v1/envelopes/{eid}/cancelar", headers=headers_a)
    assert client.get(f"/s/{token}").status_code == 410
    assert client.post(f"/s/{token}/codigo", json={}).status_code == 410
    assert email.sent == []


def test_codigo_vencido_nao_conta_como_erro(
    client: TestClient,
    headers_a: dict[str, str],
    pdf_bytes: bytes,
    email: FakeEmail,
    database_url: str,
) -> None:
    _, (token,) = make(client, headers_a, pdf_bytes)
    code = ask_code(client, token, email)
    sql(database_url, "UPDATE signers SET otp_expires_at = now() - interval '1 second'")
    r = accept(client, token, code)
    assert r.status_code == 422 and "expirado" in r.json()["motivo"]
    sql(database_url, "UPDATE signers SET otp_last_sent_at = now() - interval '2 minutes'")
    code = ask_code(client, token, email)
    assert accept(client, token, code).status_code == 200


def test_cinco_erros_bloqueiam_o_token(
    client: TestClient,
    headers_a: dict[str, str],
    pdf_bytes: bytes,
    email: FakeEmail,
) -> None:
    _, (token,) = make(client, headers_a, pdf_bytes)
    code = ask_code(client, token, email)
    wrong = "000000" if code != "000000" else "111111"
    statuses = [accept(client, token, wrong).status_code for _ in range(5)]
    assert statuses == [422, 422, 422, 422, 403]
    # Bloqueado: nem o código certo funciona, nem a página, nem novo código.
    assert accept(client, token, code).status_code == 403
    assert client.get(f"/s/{token}").status_code == 403
    assert client.post(f"/s/{token}/codigo", json={}).status_code == 403
    assert client.get(f"/s/{token}/pdf").status_code == 403


def test_nome_errado_conta_como_erro(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes, email: FakeEmail
) -> None:
    _, (token,) = make(client, headers_a, pdf_bytes)
    code = ask_code(client, token, email)
    assert accept(client, token, code, name="Outra Pessoa").status_code == 422
    assert accept(client, token, code).status_code == 200  # o código ainda vale


def test_cpf_exigido_quando_informado(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes, email: FakeEmail
) -> None:
    signers = [{"nome": "Maria da Silva", "email": "m@exemplo.invalid", "cpf": "529.982.247-25"}]
    _, (token,) = make(client, headers_a, pdf_bytes, signatarios=signers)
    assert 'id="cpf"' in client.get(f"/s/{token}").text
    code = ask_code(client, token, email)
    assert accept(client, token, code).status_code == 422  # sem CPF
    assert accept(client, token, code, cpf="111.111.111-11").status_code == 422
    assert accept(client, token, code, cpf="529.982.247-25").status_code == 200


def test_codigo_novo_invalida_o_anterior_e_reenvio_limitado(
    client: TestClient,
    headers_a: dict[str, str],
    pdf_bytes: bytes,
    email: FakeEmail,
    database_url: str,
) -> None:
    _, (token,) = make(client, headers_a, pdf_bytes)
    first = ask_code(client, token, email)
    r = client.post(f"/s/{token}/codigo", json={})
    assert r.status_code == 429 and r.headers["retry-after"]  # menos de 60 s depois
    for _ in range(4):
        sql(database_url, "UPDATE signers SET otp_last_sent_at = now() - interval '2 minutes'")
        assert client.post(f"/s/{token}/codigo", json={}).status_code == 202
    sql(database_url, "UPDATE signers SET otp_last_sent_at = now() - interval '2 minutes'")
    assert client.post(f"/s/{token}/codigo", json={}).status_code == 429  # 5 envios é o teto
    assert len(email.sent) == 5
    if email.last_code != first:
        assert accept(client, token, first).status_code == 422


def test_falha_no_email_nao_consome_reenvio(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes, email: FakeEmail
) -> None:
    _, (token,) = make(client, headers_a, pdf_bytes)
    email.fail = True
    assert client.post(f"/s/{token}/codigo", json={}).status_code == 503
    email.fail = False
    assert client.post(f"/s/{token}/codigo", json={}).status_code == 202  # sem espera de 60 s


def test_codigo_nao_fica_em_claro_no_banco(
    client: TestClient,
    headers_a: dict[str, str],
    pdf_bytes: bytes,
    email: FakeEmail,
    database_url: str,
) -> None:
    _, (token,) = make(client, headers_a, pdf_bytes)
    code = ask_code(client, token, email)
    with psycopg.connect(database_url) as conn:
        (stored,) = conn.execute("SELECT otp_hash FROM signers").fetchone()  # type: ignore[misc]
    assert stored != code and len(stored) == 64


def test_dois_signatarios_so_finaliza_com_ambos(
    client: TestClient,
    headers_a: dict[str, str],
    pdf_bytes: bytes,
    email: FakeEmail,
    callback: FakeCallback,
) -> None:
    signers = [
        {"nome": "Maria da Silva", "email": "maria@exemplo.invalid"},
        {"nome": "João Souza", "email": "joao@exemplo.invalid"},
    ]
    eid, (t1, t2) = make(client, headers_a, pdf_bytes, signatarios=signers)
    assert accept(client, t1, ask_code(client, t1, email)).status_code == 200
    mid = client.get(f"/v1/envelopes/{eid}", headers=headers_a).json()
    assert mid["status"] == "PENDENTE" and mid["sha256Final"] is None
    assert callback.notified == []
    assert client.get(f"/v1/envelopes/{eid}/pdf", headers=headers_a).status_code == 409
    assert accept(client, t2, ask_code(client, t2, email), name="Joao souza").status_code == 200
    done = client.get(f"/v1/envelopes/{eid}", headers=headers_a).json()
    assert done["status"] == "ASSINADO" and done["sha256Final"]
    assert len(callback.notified) == 1
    final = client.get(f"/v1/envelopes/{eid}/pdf", headers=headers_a).content
    assert "João Souza" in PdfReader(io.BytesIO(final)).pages[-1].extract_text()


def test_callback_assinado_com_hmac(
    settings: Any,
    headers_a: dict[str, str],
    pdf_bytes: bytes,
    email: FakeEmail,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from rubrica_service.main import create_app

    calls: list[dict[str, Any]] = []

    def fake_post(url: str, **kwargs: Any) -> httpx.Response:
        calls.append({"url": url, **kwargs})
        return httpx.Response(204)

    monkeypatch.setattr(httpx, "post", fake_post)
    c = TestClient(create_app(settings, email=email))  # notificador real, rede falsa
    eid, (token,) = make(c, headers_a, pdf_bytes, callbackUrl="https://cliente.invalid/cb")
    assert accept(c, token, ask_code(c, token, email)).status_code == 200
    assert len(calls) == 1
    call = calls[0]
    assert call["url"] == "https://cliente.invalid/cb"
    assert call["content"] == f'{{"envelopeId":"{eid}","status":"ASSINADO"}}'.encode()
    assert call["headers"]["X-Rubrica-Signature"] == sign_body(CALLBACK_SECRET, call["content"])
    assert call["follow_redirects"] is False
    # o HMAC confere com o cálculo independente
    import hashlib
    import hmac

    expected = hmac.new(CALLBACK_SECRET.encode(), call["content"], hashlib.sha256).hexdigest()
    assert call["headers"]["X-Rubrica-Signature"] == f"sha256={expected}"


def test_callback_que_falha_nao_quebra_o_aceite(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(url: str, **kwargs: Any) -> httpx.Response:
        raise httpx.ConnectError("fora")

    monkeypatch.setattr(httpx, "post", boom)
    now = datetime.now(UTC)
    envelope = Envelope(
        "i", "cliente-a", "t", "ASSINADO", None, "https://x.invalid/cb", "h", "f", now, now, now
    )
    HttpCallbackNotifier({"cliente-a": CALLBACK_SECRET}).notify(envelope)  # não lança


def test_csrf_e_origem(client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes) -> None:
    _, (token,) = make(client, headers_a, pdf_bytes)
    form = client.post(f"/s/{token}/codigo", content=b"x=1", headers={"Content-Type": "text/plain"})
    assert form.status_code == 415
    urlenc = client.post(f"/s/{token}/codigo", data={"a": "b"})
    assert urlenc.status_code == 415
    cross = client.post(f"/s/{token}/codigo", json={}, headers={"Origin": "https://evil.invalid"})
    assert cross.status_code == 403
    site = client.post(f"/s/{token}/codigo", json={}, headers={"Sec-Fetch-Site": "cross-site"})
    assert site.status_code == 403
    same = client.post(f"/s/{token}/codigo", json={}, headers={"Origin": "http://testserver"})
    assert same.status_code in (202, 503)


def test_corpo_publico_grande_413(client: TestClient) -> None:
    r = client.post("/s/x/aceite", content=b"{" + b" " * 5000 + b"}", headers=JSON)
    assert r.status_code == 413


def test_rate_limit_por_token(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes
) -> None:
    _, (token,) = make(client, headers_a, pdf_bytes)
    codes = [client.get(f"/s/{token}/pdf").status_code for _ in range(35)]
    assert codes.count(200) == 30 and codes[-1] == 429


def test_rate_limit_por_ip(client: TestClient) -> None:
    codes = [client.get(f"/s/token-{n}").status_code for n in range(125)]
    assert codes[:120] == [404] * 120 and set(codes[120:]) == {429}


def test_pagina_escapa_html(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes
) -> None:
    _, (token,) = make(client, headers_a, pdf_bytes, titulo="<script>alert(1)</script>")
    page = client.get(f"/s/{token}").text
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;" in page


def test_log_sem_dado_pessoal(
    client: TestClient,
    headers_a: dict[str, str],
    pdf_bytes: bytes,
    email: FakeEmail,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level("INFO")
    _, (token,) = make(client, headers_a, pdf_bytes)
    code = ask_code(client, token, email)
    accept(client, token, code)
    accept(client, token, code)
    # Só os logs do serviço: o do cliente de teste (httpx) imprime a URL, que em produção o
    # uvicorn silencia com --no-access-log (ver test_dockerfile_sem_access_log).
    log = "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("rubrica_service"))
    for secret in (token, code, "maria@exemplo.invalid", "Maria", "5511999990000"):
        assert secret not in log
    assert "envelope criado" in log


def test_dockerfile_sem_access_log() -> None:
    """O token está no caminho `/s/{token}`: o log de acesso do uvicorn o gravaria."""
    from pathlib import Path

    root = Path(__file__).parent.parent
    assert "--no-access-log" in (root / "Dockerfile").read_text()
    assert "--no-access-log" in (root / "Makefile").read_text()
