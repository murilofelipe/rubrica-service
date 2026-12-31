"""Fluxo público de assinatura, evidências, bloqueios e callback."""

from __future__ import annotations

import hashlib
import io
import time
from datetime import UTC, datetime
from typing import Any

import httpx
import psycopg
import pytest
from conftest import CALLBACK_SECRET, EVID, envelope_body
from fakes import FakeCallback, FakeEmail
from fastapi.testclient import TestClient
from pypdf import PdfReader

from rubrica_service.adapters.aes_cipher import AesGcmCipher
from rubrica_service.adapters.http_callback import HttpCallbackNotifier, sign_body
from rubrica_service.adapters.pdf_tools import PypdfReportlabTools
from rubrica_service.adapters.postgres_repository import PostgresRepository
from rubrica_service.domain import ACCEPT_TEXT, ACCEPT_TEXT_VERSION, Envelope
from rubrica_service.use_cases import Signing

EVID_HEADERS = {"X-Evidencia-Ip": EVID["ip"], "X-Evidencia-User-Agent": EVID["userAgent"]}


def make(
    client: TestClient, headers: dict[str, str], pdf: bytes, **kw: object
) -> tuple[str, list[str]]:
    r = client.post("/v1/envelopes", headers=headers, json=envelope_body(pdf, **kw))
    assert r.status_code == 201, r.text
    body = r.json()
    return body["id"], [s["token"] for s in body["signatarios"]]


def request_code(client: TestClient, headers: dict[str, str], token: str) -> Any:
    return client.post(f"/v1/assinaturas/{token}/codigo", headers=headers, json={"evidencia": EVID})


def ask_code(client: TestClient, headers: dict[str, str], token: str, email: FakeEmail) -> str:
    r = client.post(f"/v1/assinaturas/{token}/codigo", headers=headers, json={"evidencia": EVID})
    assert r.status_code == 202, r.text
    return email.last_code


def accept(
    client: TestClient,
    headers: dict[str, str],
    token: str,
    code: str,
    name: str = "Maria da Silva",
    **kw: Any,
) -> Any:
    return client.post(
        f"/v1/assinaturas/{token}/aceite",
        json={"codigo": code, "nome": name, "evidencia": EVID, **kw},
        headers=headers,
    )


def view(client: TestClient, headers: dict[str, str], token: str, path: str = "") -> Any:
    return client.get(f"/v1/assinaturas/{token}{path}", headers={**headers, **EVID_HEADERS})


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

    page = view(client, headers_a, token)
    assert page.status_code == 200
    assert page.json() == {
        "titulo": "Contrato de teste",
        "signatario": {"nome": "Maria da Silva", "emailMascarado": "m***@exemplo.invalid"},
        "status": "PENDENTE",
        "exigeCpf": False,
        "expiraEm": page.json()["expiraEm"],
        "textoAceite": ACCEPT_TEXT,
        "versaoTextoAceite": ACCEPT_TEXT_VERSION,
    }
    assert page.headers["cache-control"] == "no-store"
    original = view(client, headers_a, token, "/pdf")
    assert original.content == pdf_bytes and original.headers["content-type"] == "application/pdf"

    code = ask_code(client, headers_a, token, email)
    assert email.sent[0][0] == "maria@exemplo.invalid"
    assert accept(client, headers_a, token, code, name="maria DA silva").json() == {
        "status": "assinado"
    }

    envelope = client.get(f"/v1/envelopes/{eid}", headers=headers_a).json()
    assert envelope["status"] == "ASSINADO"
    evidence = envelope["signatarios"][0]["evidencia"]
    assert evidence["metodo"] == "EMAIL_OTP"
    assert evidence["versaoTextoAceite"] == ACCEPT_TEXT_VERSION
    assert evidence["userAgent"] == EVID["userAgent"]
    assert evidence["ip"] == EVID["ip"]  # repassado pelo integrador, não o do socket
    assert evidence["atestadoPor"] == "cliente-a"  # o iss que atestou
    assert evidence["sha256Documento"] == hashlib.sha256(pdf_bytes).hexdigest()

    final = client.get(f"/v1/envelopes/{eid}/pdf", headers=headers_a)
    assert final.status_code == 200 and final.headers["content-type"] == "application/pdf"
    assert hashlib.sha256(final.content).hexdigest() == envelope["sha256Final"]
    reader = PdfReader(io.BytesIO(final.content))
    assert len(reader.pages) == 2  # original + página de evidências
    text = reader.pages[1].extract_text()
    assert "evidências" in text and hashlib.sha256(pdf_bytes).hexdigest()[:20] in text
    assert "Maria da Silva" in text and "EMAIL_OTP" in text and "cliente-a" in text
    assert [e.status for e in callback.notified] == ["ASSINADO"]
    assert view(client, headers_a, token).json()["status"] == "ASSINADO"


def test_cliente_b_nao_opera_token_de_a(
    client: TestClient,
    headers_a: dict[str, str],
    auth_b: dict[str, str],
    pdf_bytes: bytes,
    email: FakeEmail,
) -> None:
    eid, (token,) = make(client, headers_a, pdf_bytes)
    assert view(client, auth_b, token).status_code == 404
    assert view(client, auth_b, token, "/pdf").status_code == 404
    url = f"/v1/assinaturas/{token}"
    assert client.post(url + "/codigo", headers=auth_b, json={"evidencia": EVID}).status_code == 404
    assert email.sent == []
    code = ask_code(client, headers_a, token, email)  # o dono ainda opera
    assert accept(client, auth_b, token, code).status_code == 404
    assert accept(client, headers_a, token, code).status_code == 200
    # mesmo 404 de token inexistente: nada revela que o token existe para outro cliente
    assert view(client, auth_b, "naoexiste").json() == view(client, auth_b, token).json()


def test_evidencia_validada(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes, email: FakeEmail
) -> None:
    _, (token,) = make(client, headers_a, pdf_bytes)
    url = f"/v1/assinaturas/{token}"
    for bad in (
        {"ip": "999.1.1.1", "userAgent": "x"},
        {"ip": "não-é-ip", "userAgent": "x"},
        {"ip": "203.0.113.7", "userAgent": "x" * 513},
        {"ip": "203.0.113.7", "userAgent": ""},
        {"ip": "203.0.113.7", "userAgent": "a\x00b"},
        {"ip": "203.0.113.7", "userAgent": "x", "extra": 1},
    ):
        r = client.post(url + "/codigo", headers=headers_a, json={"evidencia": bad})
        assert r.status_code == 422, bad
    assert client.post(url + "/codigo", headers=headers_a, json={}).status_code == 422
    ok = {"ip": "2001:db8::1", "userAgent": "x" * 512}  # IPv6 e 512 caracteres valem
    assert (
        client.post(url + "/codigo", headers=headers_a, json={"evidencia": ok}).status_code == 202
    )
    assert email.last_code
    # GET: evidência nos cabeçalhos
    assert client.get(url, headers=headers_a).status_code == 422
    bad_ip = {**headers_a, "X-Evidencia-Ip": "x", "X-Evidencia-User-Agent": "a"}
    r = client.get(url, headers=bad_ip)
    assert r.status_code == 422 and "x" not in r.json().get("motivo", "").split()


def test_guarda_ip_do_integrador_e_nao_o_do_socket(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes, email: FakeEmail
) -> None:
    eid, (token,) = make(client, headers_a, pdf_bytes)
    code = ask_code(client, headers_a, token, email)
    ev = {"ip": "2001:db8::abcd", "userAgent": "Outro/2.0"}
    r = accept(client, {**headers_a, "X-Forwarded-For": "6.6.6.6"}, token, code, evidencia=ev)
    assert r.status_code == 200
    saved = client.get(f"/v1/envelopes/{eid}", headers=headers_a).json()["signatarios"][0]
    assert saved["evidencia"]["ip"] == "2001:db8::abcd"
    assert saved["evidencia"]["userAgent"] == "Outro/2.0"


def test_token_reusado_depois_de_assinar(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes, email: FakeEmail
) -> None:
    _, (token,) = make(client, headers_a, pdf_bytes)
    code = ask_code(client, headers_a, token, email)
    assert accept(client, headers_a, token, code).status_code == 200
    assert accept(client, headers_a, token, code).status_code == 409
    assert (
        client.post(
            f"/v1/assinaturas/{token}/codigo", headers=headers_a, json={"evidencia": EVID}
        ).status_code
        == 409
    )
    assert view(client, headers_a, token).json()["status"] == "ASSINADO"


def test_token_desconhecido_404(client: TestClient, headers_a: dict[str, str]) -> None:
    assert view(client, headers_a, "naoexiste").status_code == 404
    url = "/v1/assinaturas/naoexiste/codigo"
    assert client.post(url, headers=headers_a, json={"evidencia": EVID}).status_code == 404
    assert accept(client, headers_a, "naoexiste", "123456").status_code == 404


def test_envelope_expirado_410(
    client: TestClient,
    headers_a: dict[str, str],
    pdf_bytes: bytes,
    email: FakeEmail,
    database_url: str,
) -> None:
    eid, (token,) = make(client, headers_a, pdf_bytes)
    code = ask_code(client, headers_a, token, email)
    sql(database_url, "UPDATE envelopes SET expires_at = now() - interval '1 minute'")
    assert view(client, headers_a, token).status_code == 410
    assert accept(client, headers_a, token, code).status_code == 410
    assert client.get(f"/v1/envelopes/{eid}", headers=headers_a).json()["status"] == "EXPIRADO"


def test_cancelado_410(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes, email: FakeEmail
) -> None:
    eid, (token,) = make(client, headers_a, pdf_bytes)
    client.post(f"/v1/envelopes/{eid}/cancelar", headers=headers_a)
    assert view(client, headers_a, token).status_code == 410
    assert (
        client.post(
            f"/v1/assinaturas/{token}/codigo", headers=headers_a, json={"evidencia": EVID}
        ).status_code
        == 410
    )
    assert email.sent == []


def test_codigo_vencido_nao_conta_como_erro(
    client: TestClient,
    headers_a: dict[str, str],
    pdf_bytes: bytes,
    email: FakeEmail,
    database_url: str,
) -> None:
    _, (token,) = make(client, headers_a, pdf_bytes)
    code = ask_code(client, headers_a, token, email)
    sql(database_url, "UPDATE signers SET otp_expires_at = now() - interval '1 second'")
    r = accept(client, headers_a, token, code)
    assert r.status_code == 422 and "expirado" in r.json()["motivo"]
    sql(database_url, "UPDATE signers SET otp_last_sent_at = now() - interval '2 minutes'")
    code = ask_code(client, headers_a, token, email)
    assert accept(client, headers_a, token, code).status_code == 200


def test_cinco_erros_bloqueiam_o_token(
    client: TestClient,
    headers_a: dict[str, str],
    pdf_bytes: bytes,
    email: FakeEmail,
) -> None:
    _, (token,) = make(client, headers_a, pdf_bytes)
    code = ask_code(client, headers_a, token, email)
    wrong = "000000" if code != "000000" else "111111"
    statuses = [accept(client, headers_a, token, wrong).status_code for _ in range(5)]
    assert statuses == [422, 422, 422, 422, 403]
    # Bloqueado: nem o código certo funciona, nem a página, nem novo código.
    assert accept(client, headers_a, token, code).status_code == 403
    assert view(client, headers_a, token).status_code == 403
    assert (
        client.post(
            f"/v1/assinaturas/{token}/codigo", headers=headers_a, json={"evidencia": EVID}
        ).status_code
        == 403
    )
    assert view(client, headers_a, token, "/pdf").status_code == 403


def test_nome_errado_conta_como_erro(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes, email: FakeEmail
) -> None:
    _, (token,) = make(client, headers_a, pdf_bytes)
    code = ask_code(client, headers_a, token, email)
    assert accept(client, headers_a, token, code, name="Outra Pessoa").status_code == 422
    assert accept(client, headers_a, token, code).status_code == 200  # o código ainda vale


def test_cpf_exigido_quando_informado(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes, email: FakeEmail
) -> None:
    signers = [{"nome": "Maria da Silva", "email": "m@exemplo.invalid", "cpf": "529.982.247-25"}]
    _, (token,) = make(client, headers_a, pdf_bytes, signatarios=signers)
    assert view(client, headers_a, token).json()["exigeCpf"] is True
    code = ask_code(client, headers_a, token, email)
    assert accept(client, headers_a, token, code).status_code == 422  # sem CPF
    assert accept(client, headers_a, token, code, cpf="111.111.111-11").status_code == 422
    assert accept(client, headers_a, token, code, cpf="529.982.247-25").status_code == 200


def test_codigo_novo_invalida_o_anterior_e_reenvio_limitado(
    client: TestClient,
    headers_a: dict[str, str],
    pdf_bytes: bytes,
    email: FakeEmail,
    database_url: str,
) -> None:
    _, (token,) = make(client, headers_a, pdf_bytes)
    first = ask_code(client, headers_a, token, email)
    r = request_code(client, headers_a, token)
    assert r.status_code == 429 and r.headers["retry-after"]  # menos de 60 s depois
    for _ in range(4):
        sql(database_url, "UPDATE signers SET otp_last_sent_at = now() - interval '2 minutes'")
        assert (
            client.post(
                f"/v1/assinaturas/{token}/codigo", headers=headers_a, json={"evidencia": EVID}
            ).status_code
            == 202
        )
    sql(database_url, "UPDATE signers SET otp_last_sent_at = now() - interval '2 minutes'")
    assert (
        client.post(
            f"/v1/assinaturas/{token}/codigo", headers=headers_a, json={"evidencia": EVID}
        ).status_code
        == 429
    )  # 5 envios é o teto
    assert len(email.sent) == 5
    if email.last_code != first:
        assert accept(client, headers_a, token, first).status_code == 422


def test_falha_no_email_nao_consome_reenvio(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes, email: FakeEmail
) -> None:
    _, (token,) = make(client, headers_a, pdf_bytes)
    email.fail = True
    assert (
        client.post(
            f"/v1/assinaturas/{token}/codigo", headers=headers_a, json={"evidencia": EVID}
        ).status_code
        == 503
    )
    email.fail = False
    assert (
        client.post(
            f"/v1/assinaturas/{token}/codigo", headers=headers_a, json={"evidencia": EVID}
        ).status_code
        == 202
    )  # sem espera de 60 s


def test_codigo_nao_fica_em_claro_no_banco(
    client: TestClient,
    headers_a: dict[str, str],
    pdf_bytes: bytes,
    email: FakeEmail,
    database_url: str,
) -> None:
    _, (token,) = make(client, headers_a, pdf_bytes)
    code = ask_code(client, headers_a, token, email)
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
    assert accept(client, headers_a, t1, ask_code(client, headers_a, t1, email)).status_code == 200
    mid = client.get(f"/v1/envelopes/{eid}", headers=headers_a).json()
    assert mid["status"] == "PENDENTE" and mid["sha256Final"] is None
    assert callback.notified == []
    assert client.get(f"/v1/envelopes/{eid}/pdf", headers=headers_a).status_code == 409
    assert (
        accept(
            client, headers_a, t2, ask_code(client, headers_a, t2, email), name="Joao souza"
        ).status_code
        == 200
    )
    done = client.get(f"/v1/envelopes/{eid}", headers=headers_a).json()
    assert done["status"] == "ASSINADO" and done["sha256Final"]
    assert len(callback.notified) == 1
    final = client.get(f"/v1/envelopes/{eid}/pdf", headers=headers_a).content
    evidence_pages = PdfReader(io.BytesIO(final)).pages[1:]  # depois do original
    assert "João Souza" in "".join(p.extract_text() for p in evidence_pages)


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
    assert accept(c, headers_a, token, ask_code(c, headers_a, token, email)).status_code == 200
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


def test_corpo_grande_413(client: TestClient, headers_a: dict[str, str]) -> None:
    r = client.post(
        "/v1/assinaturas/x/aceite",
        content=b"{" + b" " * 9000 + b"}",
        headers={**headers_a, "Content-Type": "application/json"},
    )
    assert r.status_code == 413


def test_rotas_publicas_nao_existem(client: TestClient, headers_a: dict[str, str]) -> None:
    """O fluxo é só interno: `/s/*` (página, PDF, código e aceite) não existe mais."""
    for method, path in (
        ("get", "/s/x"),
        ("get", "/s/x/pdf"),
        ("post", "/s/x/codigo"),
        ("post", "/s/x/aceite"),
    ):
        r = client.request(method, path, json={} if method == "post" else None)
        assert r.status_code == 404, path
        r = client.request(method, path, headers=headers_a, json={} if method == "post" else None)
        assert r.status_code == 404, path


def test_rate_limit_por_token(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes
) -> None:
    _, (token,) = make(client, headers_a, pdf_bytes)
    codes = [view(client, headers_a, token, "/pdf").status_code for _ in range(35)]
    assert codes.count(200) == 30 and codes[-1] == 429


def test_log_sem_dado_pessoal(
    client: TestClient,
    headers_a: dict[str, str],
    pdf_bytes: bytes,
    email: FakeEmail,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level("INFO")
    _, (token,) = make(client, headers_a, pdf_bytes)
    code = ask_code(client, headers_a, token, email)
    accept(client, headers_a, token, code)
    accept(client, headers_a, token, code)
    # Só os logs do serviço: o do cliente de teste (httpx) imprime a URL, que em produção o
    # uvicorn silencia com --no-access-log (ver test_dockerfile_sem_access_log).
    log = "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("rubrica_service"))
    for secret in (token, code, "maria@exemplo.invalid", "Maria", "5511999990000", EVID["ip"]):
        assert secret not in log
    assert "envelope criado" in log


def test_dockerfile_sem_access_log() -> None:
    """O token está no caminho `/v1/assinaturas/{token}`: o log de acesso do uvicorn o gravaria."""
    from pathlib import Path

    root = Path(__file__).parent.parent
    assert "--no-access-log" in (root / "Dockerfile").read_text()
    assert "--no-access-log" in (root / "Makefile").read_text()


# --- Cópia assinada por e-mail ------------------------------------------------------------------
TWO_SIGNERS = [
    {"nome": "Maria da Silva", "email": "maria@exemplo.invalid"},
    {"nome": "Joao Souza", "email": "joao@exemplo.invalid"},
]


@pytest.fixture
def sleeps(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Nenhum teste espera de verdade entre as tentativas."""
    waits: list[float] = []
    monkeypatch.setattr(time, "sleep", waits.append)
    return waits


def sign(
    client: TestClient,
    headers: dict[str, str],
    token: str,
    email: FakeEmail,
    name: str = "Maria da Silva",
) -> None:
    r = accept(client, headers, token, ask_code(client, headers, token, email), name=name)
    assert r.status_code == 200, r.text


def test_quem_assina_recebe_o_pdf_final(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes, email: FakeEmail
) -> None:
    eid, (token,) = make(client, headers_a, pdf_bytes)
    sign(client, headers_a, token, email)
    envelope = client.get(f"/v1/envelopes/{eid}", headers=headers_a).json()
    (copy,) = email.signed
    assert copy["to"] == "maria@exemplo.invalid" and copy["name"] == "Maria da Silva"
    assert hashlib.sha256(copy["pdf"]).hexdigest() == envelope["sha256Final"] == copy["sha256"]
    assert len(email.sent) == 1  # o código continua à parte


def test_com_dois_signatarios_so_envia_depois_de_todos(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes, email: FakeEmail
) -> None:
    _, (first, second) = make(client, headers_a, pdf_bytes, signatarios=TWO_SIGNERS)
    sign(client, headers_a, first, email)
    assert email.signed_attempts == []
    sign(client, headers_a, second, email, name="Joao Souza")
    assert [c["to"] for c in email.signed] == ["maria@exemplo.invalid", "joao@exemplo.invalid"]
    assert len(set(email.signed_attempts)) == 2


def test_falha_no_email_nao_desfaz_a_assinatura(
    client: TestClient,
    headers_a: dict[str, str],
    pdf_bytes: bytes,
    email: FakeEmail,
    sleeps: list[float],
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level("INFO")
    eid, (token,) = make(client, headers_a, pdf_bytes)
    email.fail_signed_to = {"maria@exemplo.invalid"}
    sign(client, headers_a, token, email)  # 200
    assert client.get(f"/v1/envelopes/{eid}", headers=headers_a).json()["status"] == "ASSINADO"
    assert len(email.signed_attempts) == 3 and len(set(email.signed_attempts)) == 1
    assert sleeps == [5, 30]
    log = "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("rubrica_service"))
    assert "copia assinada enviados=0 falhas=1" in log
    assert "maria@exemplo.invalid" not in log and "Maria" not in log


def test_falha_de_um_signatario_nao_bloqueia_o_outro(
    client: TestClient,
    headers_a: dict[str, str],
    pdf_bytes: bytes,
    email: FakeEmail,
    sleeps: list[float],
) -> None:
    _, (first, second) = make(client, headers_a, pdf_bytes, signatarios=TWO_SIGNERS)
    email.fail_signed_to = {"maria@exemplo.invalid"}
    sign(client, headers_a, first, email)
    sign(client, headers_a, second, email, name="Joao Souza")
    assert [c["to"] for c in email.signed] == ["joao@exemplo.invalid"]
    assert len(email.signed_attempts) == 4


def test_copia_de_envelope_alheio_ou_excluido_nao_sai(
    settings: Any,
    client: TestClient,
    headers_a: dict[str, str],
    pdf_bytes: bytes,
    email: FakeEmail,
) -> None:
    eid, (token,) = make(client, headers_a, pdf_bytes)
    repo = PostgresRepository(settings.database_url, AesGcmCipher(settings.pdf_encryption_key))
    signing = Signing(repo, PypdfReportlabTools(), email)
    signing.send_signed_copies("cliente-a", eid)  # ainda pendente
    sign(client, headers_a, token, email)
    email.signed_attempts.clear()
    signing.send_signed_copies("cliente-b", eid)
    client.delete("/v1/envelopes?externalRef=contrato-1", headers=headers_a)
    signing.send_signed_copies("cliente-a", eid)
    assert email.signed_attempts == []
