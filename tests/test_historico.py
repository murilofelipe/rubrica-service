"""Histórico imutável (append-only, hash encadeado), crypto-shredding LGPD e evidências."""

from __future__ import annotations

import hashlib
import io
import json
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from typing import Any

import psycopg
import pytest
from conftest import EVID
from fakes import FakeEmail
from fastapi.testclient import TestClient
from pypdf import PdfReader
from test_signing import accept, ask_code, make, request_code, view

from rubrica_service.domain import GENESIS_HASH


def history(client: TestClient, headers: dict[str, str], eid: str) -> Any:
    return client.get(f"/v1/envelopes/{eid}/historico", headers=headers)


def sign_all(
    client: TestClient, headers: dict[str, str], pdf: bytes, email: FakeEmail
) -> tuple[str, str]:
    eid, (token,) = make(client, headers, pdf)
    assert view(client, headers, token).status_code == 200
    assert view(client, headers, token, "/pdf").status_code == 200
    code = ask_code(client, headers, token, email)
    assert accept(client, headers, token, code).status_code == 200
    return eid, token


@contextmanager
def trigger_off(url: str) -> Iterator[psycopg.Connection[Any]]:
    """Só o teste (dono do banco) desliga o trigger, para simular adulteração por fora do app."""
    with psycopg.connect(url, autocommit=True) as conn:
        conn.execute("ALTER TABLE envelope_eventos DISABLE TRIGGER envelope_eventos_imutavel")
        try:
            yield conn
        finally:
            conn.execute("ALTER TABLE envelope_eventos ENABLE TRIGGER envelope_eventos_imutavel")


def test_cadeia_integra_no_fluxo_completo(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes, email: FakeEmail
) -> None:
    eid, _ = sign_all(client, headers_a, pdf_bytes, email)
    client.get(f"/v1/envelopes/{eid}/pdf", headers=headers_a)
    body = history(client, headers_a, eid).json()
    assert [e["tipo"] for e in body["eventos"]] == [
        "CRIADO", "LINK_ABERTO", "PDF_BAIXADO", "CODIGO_ENVIADO", "ASSINADO_POR", "CONCLUIDO",
        "PDF_BAIXADO",
    ]  # fmt: skip
    assert body["verificacao"] == "ok" and body["quebradaEm"] is None
    events = body["eventos"]
    assert [e["seq"] for e in events] == list(range(1, 8))
    assert events[0]["hashAnterior"] == GENESIS_HASH
    for before, after in zip(events, events[1:], strict=False):
        assert after["hashAnterior"] == before["hash"]
    assert body["ultimoHash"] == events[-1]["hash"]
    # atores: o integrador que atestou; o serviço no que é dele
    assert {e["ator"] for e in events} == {"cliente-a", "rubrica-service"}
    assert events[5]["ator"] == "rubrica-service" and events[5]["dados"]["sha256Final"]
    assert events[4]["pessoal"]["ip"] == EVID["ip"]
    assert events[4]["pessoal"]["nomeDigitado"] == "Maria da Silva"
    assert all(e["anonimizado"] is False for e in events)


def test_hash_confere_com_calculo_independente(
    client: TestClient,
    headers_a: dict[str, str],
    pdf_bytes: bytes,
    email: FakeEmail,
    database_url: str,
) -> None:
    """sha256(hash_anterior || json canônico ordenado do evento), recalculado direto do banco."""
    eid, _ = sign_all(client, headers_a, pdf_bytes, email)
    import base64

    with psycopg.connect(database_url) as conn:
        rows = conn.execute(
            "SELECT envelope_id::text, client, seq, tipo, ocorrido_em AT TIME ZONE 'UTC', ator, "
            "signatario_id::text, dados, pessoal, hash_anterior, hash "
            "FROM envelope_eventos WHERE envelope_id=%s ORDER BY seq",
            (eid,),
        ).fetchall()
    previous = "0" * 64
    for env, cli, seq, tipo, at, ator, signer, dados, pessoal, prev, digest in rows:
        canonical = json.dumps(
            {
                "envelopeId": env, "cliente": cli, "seq": seq, "tipo": tipo,
                "ocorridoEm": at.isoformat() + "+00:00", "ator": ator, "signatarioId": signer,
                "dados": dados,
                "pessoal": base64.b64encode(bytes(pessoal)).decode() if pessoal else None,
            },
            sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        )  # fmt: skip
        assert prev == previous
        assert digest == hashlib.sha256((previous + canonical).encode()).hexdigest()
        previous = digest


def test_update_delete_e_truncate_recusados_pelo_banco(
    client: TestClient,
    headers_a: dict[str, str],
    pdf_bytes: bytes,
    database_url: str,
) -> None:
    eid, _ = make(client, headers_a, pdf_bytes)
    with psycopg.connect(database_url, autocommit=True) as conn:
        for statement in (
            "UPDATE envelope_eventos SET ator = 'x' WHERE envelope_id = %s",
            "DELETE FROM envelope_eventos WHERE envelope_id = %s",
            "TRUNCATE envelope_eventos",
        ):
            params = () if statement.startswith("TRUNCATE") else (eid,)
            with pytest.raises(psycopg.errors.IntegrityConstraintViolation, match="acréscimo"):
                conn.execute(statement, params)  # type: ignore[arg-type]
        count = conn.execute(
            "SELECT count(*) FROM envelope_eventos WHERE envelope_id=%s", (eid,)
        ).fetchone()
    assert count == (1,)


def test_verificacao_detecta_adulteracao(
    client: TestClient,
    headers_a: dict[str, str],
    pdf_bytes: bytes,
    email: FakeEmail,
    database_url: str,
) -> None:
    eid, _ = sign_all(client, headers_a, pdf_bytes, email)
    assert history(client, headers_a, eid).json()["verificacao"] == "ok"
    with trigger_off(database_url) as conn:
        # 1) conteúdo alterado
        conn.execute(
            "UPDATE envelope_eventos SET ator='intruso' WHERE envelope_id=%s AND seq=3", (eid,)
        )
        body = history(client, headers_a, eid).json()
        assert body["verificacao"] == "quebrada" and body["quebradaEm"] == 3
        conn.execute(
            "UPDATE envelope_eventos SET ator='cliente-a' WHERE envelope_id=%s AND seq=3", (eid,)
        )
        assert history(client, headers_a, eid).json()["verificacao"] == "ok"
        # 2) campo pessoal cifrado trocado (o hash cobre o texto cifrado)
        conn.execute(
            "UPDATE envelope_eventos SET pessoal = '\\x00'::bytea WHERE envelope_id=%s AND seq=5",
            (eid,),
        )
        assert history(client, headers_a, eid).json()["quebradaEm"] == 5
    with trigger_off(database_url) as conn:
        # 3) linha apagada do meio: o evento seguinte perde o elo
        conn.execute("DELETE FROM envelope_eventos WHERE envelope_id=%s AND seq=2", (eid,))
        assert history(client, headers_a, eid).json()["quebradaEm"] == 3  # o seguinte ao buraco


def test_historico_isolado_por_cliente(
    client: TestClient, headers_a: dict[str, str], auth_b: dict[str, str], pdf_bytes: bytes
) -> None:
    eid, _ = make(client, headers_a, pdf_bytes)
    assert history(client, auth_b, eid).status_code == 404
    assert history(client, headers_a, "abc").status_code == 404
    assert history(client, headers_a, "00000000-0000-0000-0000-000000000000").status_code == 404
    assert client.get(f"/v1/envelopes/{eid}/historico").status_code == 401


def test_dados_pessoais_nao_ficam_em_claro_no_banco(
    client: TestClient,
    headers_a: dict[str, str],
    pdf_bytes: bytes,
    email: FakeEmail,
    database_url: str,
) -> None:
    eid, _ = sign_all(client, headers_a, pdf_bytes, email)
    with psycopg.connect(database_url) as conn:
        rows = conn.execute(
            "SELECT dados, pessoal FROM envelope_eventos WHERE envelope_id=%s", (eid,)
        ).fetchall()
    blob = "".join(dados + bytes(pessoal or b"").hex() for dados, pessoal in rows)
    raw = b"".join(bytes(p) for _, p in rows if p)
    for secret in (EVID["ip"], EVID["userAgent"], "Maria", "maria@exemplo.invalid"):
        assert secret not in blob and secret.encode() not in raw


def test_erros_bloqueio_e_cancelamento_entram_no_historico(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes, email: FakeEmail
) -> None:
    eid, (token,) = make(client, headers_a, pdf_bytes)
    code = ask_code(client, headers_a, token, email)
    wrong = "000000" if code != "000000" else "111111"
    for _ in range(5):
        accept(client, headers_a, token, wrong)
    body = history(client, headers_a, eid).json()
    kinds = [e["tipo"] for e in body["eventos"]]
    assert kinds.count("CODIGO_ERRADO") == 5 and kinds[-1] == "BLOQUEADO"
    errors = [e for e in body["eventos"] if e["tipo"] == "CODIGO_ERRADO"]
    assert [e["dados"]["tentativa"] for e in errors] == [1, 2, 3, 4, 5]
    assert all("codigo" not in e["dados"] for e in body["eventos"])  # o palpite não é gravado
    client.post(f"/v1/envelopes/{eid}/cancelar", headers=headers_a)
    client.post(f"/v1/envelopes/{eid}/cancelar", headers=headers_a)  # idempotente: 1 evento só
    body = history(client, headers_a, eid).json()
    assert [e["tipo"] for e in body["eventos"]].count("CANCELADO") == 1
    assert body["verificacao"] == "ok"


def test_falha_no_email_nao_deixa_evento(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes, email: FakeEmail
) -> None:
    eid, (token,) = make(client, headers_a, pdf_bytes)
    email.fail = True
    assert request_code(client, headers_a, token).status_code == 503
    kinds = [e["tipo"] for e in history(client, headers_a, eid).json()["eventos"]]
    assert kinds == ["CRIADO"]  # a transação inteira voltou


def test_acoes_recusadas_nao_geram_evento(
    client: TestClient, headers_a: dict[str, str], auth_b: dict[str, str], pdf_bytes: bytes
) -> None:
    eid, (token,) = make(client, headers_a, pdf_bytes)
    view(client, auth_b, token)  # 404: token de outro cliente
    view(client, headers_a, "naoexiste")
    kinds = [e["tipo"] for e in history(client, headers_a, eid).json()["eventos"]]
    assert kinds == ["CRIADO"]


def test_lgpd_crypto_shredding_mantem_cadeia_verificavel(
    client: TestClient,
    headers_a: dict[str, str],
    pdf_bytes: bytes,
    email: FakeEmail,
    database_url: str,
) -> None:
    eid, _ = sign_all(client, headers_a, pdf_bytes, email)
    before = history(client, headers_a, eid).json()
    assert before["eventos"][4]["pessoal"]["ip"] == EVID["ip"]
    with psycopg.connect(database_url) as conn:
        stored_before = conn.execute(
            "SELECT seq, pessoal, hash FROM envelope_eventos WHERE envelope_id=%s ORDER BY seq",
            (eid,),
        ).fetchall()
        assert conn.execute("SELECT count(*) FROM envelope_chaves").fetchone() == (1,)

    r = client.delete("/v1/envelopes?externalRef=contrato-1", headers=headers_a)
    assert r.json() == {"removidos": 1}

    with psycopg.connect(database_url) as conn:
        assert conn.execute("SELECT count(*) FROM envelope_chaves").fetchone() == (0,)  # destruída
        assert conn.execute("SELECT count(*) FROM envelopes").fetchone() == (0,)
        stored_after = conn.execute(
            "SELECT seq, pessoal, hash FROM envelope_eventos WHERE envelope_id=%s ORDER BY seq",
            (eid,),
        ).fetchall()
    # nada foi reescrito: as linhas antigas são idênticas, só ganhou o evento novo
    assert stored_after[: len(stored_before)] == stored_before
    assert len(stored_after) == len(stored_before) + 1

    after = history(client, headers_a, eid).json()
    assert after["verificacao"] == "ok"  # a cadeia segue verificável sem a chave
    assert after["eventos"][-1]["tipo"] == "EXCLUIDO_LGPD"
    for old, new in zip(before["eventos"], after["eventos"], strict=False):
        assert new["hash"] == old["hash"]
        if old["pessoal"] is not None:
            assert new["pessoal"] is None and new["anonimizado"] is True
        else:
            assert new["anonimizado"] is False
    assert EVID["ip"] not in json.dumps(after)
    assert client.get(f"/v1/envelopes/{eid}", headers=headers_a).status_code == 404


def test_pagina_de_evidencias_resume_historico_e_traz_o_hash(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes, email: FakeEmail
) -> None:
    eid, _ = sign_all(client, headers_a, pdf_bytes, email)
    final = client.get(f"/v1/envelopes/{eid}/pdf", headers=headers_a).content
    text = "".join(p.extract_text() for p in PdfReader(io.BytesIO(final)).pages[1:])
    text = text.replace("\n", "")
    events = history(client, headers_a, eid).json()["eventos"]
    signed = next(e for e in events if e["tipo"] == "ASSINADO_POR")
    assert "Histórico de eventos" in text and "ASSINADO_POR" in text and "CRIADO" in text
    assert signed["hash"] in text  # hash do último evento antes do PDF final existir
    # o CONCLUIDO vem logo depois e se encadeia nesse hash, e guarda o hash do PDF final
    concluded = events[events.index(signed) + 1]
    assert concluded["tipo"] == "CONCLUIDO" and concluded["hashAnterior"] == signed["hash"]
    assert hashlib.sha256(final).hexdigest() == concluded["dados"]["sha256Final"]


def test_apendices_concorrentes_nao_quebram_a_cadeia(
    client: TestClient, headers_a: dict[str, str], pdf_bytes: bytes
) -> None:
    eid, (token,) = make(client, headers_a, pdf_bytes)
    with ThreadPoolExecutor(8) as pool:
        codes = list(pool.map(lambda _: view(client, headers_a, token).status_code, range(16)))
    assert codes == [200] * 16
    body = history(client, headers_a, eid).json()
    assert len(body["eventos"]) == 17 and body["verificacao"] == "ok"
